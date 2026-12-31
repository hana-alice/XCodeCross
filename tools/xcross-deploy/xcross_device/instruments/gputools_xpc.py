"""Device-agnostic Windows client for Apple's iOS 17+ `com.apple.gputools.remote.agent` RemoteXPC daemon.

Implements:
- Pure-Python NSKeyedArchiver secure-coding codec for GT*/DY* payloads.
- Bidirectional RemoteXPC framing (single-reader HTTP/2 frame pump, per-stream XPC
  reassembly, receive-window replenishment, outbound flow-control waiting, empty `{}`
  reply handling, and symmetric daemon handshake).
- Host `GTFileWriterService` receiver that safely streams `.gputrace` bundles directly
  from iPhone to Windows over USB or wireless RemotePairing RSD without HouseArrest.
- Read-only `probe_gputools(...)` and engine-agnostic `capture_metal_frame(...)`.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from pathlib import Path, PurePosixPath
import plistlib
import shutil
import sys
from typing import Any, Callable
import uuid
import zlib

from .target import connect_rsd, resolve_pid_info, rsd_device_meta

GPUTOOLS_REMOTE_SERVICE = "com.apple.gputools.remote.agent"
HOST_FILE_WRITER_PORT = 3
MAX_TRANSFER_FILES = 10_000
MAX_TRANSFER_DEPTH = 16
DISK_SAFETY_MARGIN = 64 * 1024 * 1024


def encode_nskeyedarchive(root_builder: Callable[..., Any]) -> bytes:
    """Serialize an Objective-C NSKeyedArchiver binary plist payload."""
    objects: list[Any] = ["$null"]
    class_uids: dict[tuple[str, tuple[str, ...]], plistlib.UID] = {}

    def add_obj(val: Any) -> plistlib.UID:
        idx = len(objects)
        objects.append(val)
        return plistlib.UID(idx)

    def add_class(name: str, superclasses: tuple[str, ...] = ("NSObject",)) -> plistlib.UID:
        key = (name, superclasses)
        if key in class_uids:
            return class_uids[key]
        uid = add_obj({"$classname": name, "$classes": [name, *superclasses]})
        class_uids[key] = uid
        return uid

    def encode_val(v: Any) -> Any:
        if v is None:
            return plistlib.UID(0)
        if isinstance(v, plistlib.UID):
            return v
        if isinstance(v, (bool, int, float, bytes)):
            return v
        if isinstance(v, str):
            return add_obj(v)
        if isinstance(v, (list, tuple)):
            cls_uid = add_class("NSArray", ("NSObject",))
            return add_obj({"$class": cls_uid, "NS.objects": [encode_val(x) for x in v]})
        if isinstance(v, dict):
            cls_uid = add_class("NSDictionary", ("NSObject",))
            return add_obj(
                {
                    "$class": cls_uid,
                    "NS.keys": [encode_val(k) for k in v],
                    "NS.objects": [encode_val(val) for val in v.values()],
                }
            )
        raise TypeError(f"Unsupported NSKeyedArchiver value type: {type(v)!r}")

    root_uid = root_builder(add_obj, add_class, encode_val)
    return plistlib.dumps(
        {
            "$version": 100000,
            "$archiver": "NSKeyedArchiver",
            "$top": {"root": root_uid},
            "$objects": objects,
        },
        fmt=plistlib.FMT_BINARY,
    )


def decode_nskeyedarchive(blob: bytes) -> Any:
    """Decode an NSKeyedArchiver binary plist into plain Python dicts/lists/primitives."""
    pl = plistlib.loads(blob)
    if not isinstance(pl, dict) or "$objects" not in pl or "$top" not in pl:
        return pl
    objects = pl["$objects"]
    memo: dict[int, Any] = {}

    def resolve(val: Any) -> Any:
        if isinstance(val, plistlib.UID):
            idx = val.data
            if idx == 0 or idx >= len(objects):
                return None
            if idx in memo:
                return memo[idx]
            raw = objects[idx]
            if isinstance(raw, dict):
                cls_uid = raw.get("$class")
                cls_name = None
                if isinstance(cls_uid, plistlib.UID) and 0 < cls_uid.data < len(objects):
                    cls_obj = objects[cls_uid.data]
                    if isinstance(cls_obj, dict):
                        cls_name = cls_obj.get("$classname")
                if cls_name in ("NSNull",):
                    memo[idx] = None
                    return None
                if cls_name in ("NSArray", "NSMutableArray", "NSSet", "NSMutableSet"):
                    res_list: list[Any] = []
                    memo[idx] = res_list
                    for item in raw.get("NS.objects", []):
                        res_list.append(resolve(item))
                    return res_list
                if cls_name in ("NSDictionary", "NSMutableDictionary"):
                    res_dict: dict[Any, Any] = {}
                    memo[idx] = res_dict
                    for k, v in zip(raw.get("NS.keys", []), raw.get("NS.objects", [])):
                        res_dict[resolve(k)] = resolve(v)
                    return res_dict
                if cls_name in ("NSString", "NSMutableString"):
                    sval = raw.get("NS.string", "")
                    memo[idx] = sval
                    return sval
                if cls_name in ("NSData", "NSMutableData"):
                    bval = raw.get("NS.data", b"")
                    memo[idx] = bval
                    return bval
                if cls_name == "NSDate":
                    dval = {"_class": "NSDate", "time": raw.get("NS.time")}
                    memo[idx] = dval
                    return dval
                if cls_name == "NSURL":
                    uval = {
                        "_class": "NSURL",
                        "base": resolve(raw.get("NS.base")),
                        "relative": resolve(raw.get("NS.relative")),
                    }
                    memo[idx] = uval
                    return uval
                res: dict[str, Any] = {"_class": cls_name} if cls_name else {}
                memo[idx] = res
                for k, v in raw.items():
                    if k != "$class":
                        res[k] = resolve(v)
                return res
            if raw == "$null":
                memo[idx] = None
                return None
            memo[idx] = raw
            return raw
        if isinstance(val, list):
            return [resolve(x) for x in val]
        if isinstance(val, dict):
            return {k: resolve(v) for k, v in val.items()}
        return val

    top = pl["$top"]
    return resolve(top["root"]) if "root" in top else {k: resolve(v) for k, v in top.items()}


def decode_reply_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Decode any embedded bplist NSKeyedArchiver fields in an XPC reply dictionary."""
    out: dict[str, Any] = {}
    for k, v in payload.items():
        if isinstance(v, bytes) and v.startswith(b"bplist"):
            try:
                out[k] = decode_nskeyedarchive(v)
            except Exception:
                out[k] = f"<bplist {len(v)}B>"
        elif isinstance(v, bytes):
            out[k] = f"<bytes {len(v)}B>"
        else:
            out[k] = v
    return out


def format_ns_error(err: Any) -> str | None:
    """Extract a readable message from a decoded NSError dict, or return None if no error."""
    if not err:
        return None
    if isinstance(err, bytes) and err.startswith(b"bplist"):
        with contextlib.suppress(Exception):
            err = decode_nskeyedarchive(err)
    if not isinstance(err, dict):
        return str(err)
    domain = err.get("NSDomain") or err.get("domain") or ""
    code = err.get("NSCode") if "NSCode" in err else err.get("code")
    info = err.get("NSUserInfo") or err.get("userInfo") or {}
    desc = ""
    if isinstance(info, dict):
        desc = str(
            info.get("NSLocalizedDescription")
            or info.get("NSLocalizedFailureReason")
            or info.get("NSDebugDescription")
            or ""
        )
    parts = [p for p in (domain, f"code={code}" if code is not None else "", desc) if p]
    return ": ".join(parts) if parts else str(err)


def encode_nsurl(url_str: str, base_url: str | None = None) -> bytes:
    """Encode an NSURL secure-coding archive."""

    def build(add_obj, add_class, enc):
        cls = add_class("NSURL", ("NSObject",))
        return add_obj(
            {
                "$class": cls,
                "NS.base": enc(base_url) if base_url else plistlib.UID(0),
                "NS.relative": enc(url_str),
            }
        )

    return encode_nskeyedarchive(build)


def encode_process_info(
    process_name: str = "xcross",
    bundle_id: str = "com.xcross.instruments",
    pid: int | None = None,
    ppid: int | None = None,
) -> bytes:
    """Encode a GTProcessInfo object for the daemon handshake."""
    real_pid = os.getpid() if pid is None else int(pid)
    real_ppid = os.getppid() if ppid is None else int(ppid)

    def build(add_obj, add_class, enc):
        cls = add_class("GTProcessInfo", ("NSObject",))
        return add_obj(
            {
                "$class": cls,
                "processName": enc(process_name),
                "arguments": enc([process_name]),
                "environment": enc({}),
                "bundleIdentifier": enc(bundle_id),
                "processIdentifier": real_pid,
                "ppid": real_ppid,
            }
        )

    return encode_nskeyedarchive(build)


def encode_host_services(host_udid: str) -> bytes:
    """Encode the host service table advertised during symmetric `allServices` handshake."""

    def build(add_obj, add_class, enc):
        sp_cls = add_class("GTServiceProperties", ("NSObject",))
        ps_cls = add_class("GTProcessService", ("NSObject",))
        arr_cls = add_class("NSArray", ("NSObject",))
        pi_cls = add_class("GTProcessInfo", ("NSObject",))
        pi_uid = add_obj(
            {
                "$class": pi_cls,
                "processName": enc("xcross"),
                "arguments": enc(["xcross"]),
                "environment": enc({}),
                "bundleIdentifier": enc("com.xcross.instruments"),
                "processIdentifier": os.getpid(),
                "ppid": os.getppid(),
            }
        )
        specs = [
            (
                "GTServiceProvider",
                0,
                [
                    "allServices",
                    "registerService:forProcess:",
                    "waitForService:completionHandler:",
                    "waitForService:error:",
                    "deregisterService:",
                    "registerObserver:",
                    "deregisterObserver:",
                ],
            ),
            (
                "GTDeviceCapabilities",
                1,
                [
                    "daemonDeviceCapabilities",
                    "gpuToolsVersionQuery",
                    "inferiorEnvironment:",
                    "deviceCompatibilityCapabilitiesWithHeapDescriptors:",
                ],
            ),
            (
                "GTURLAccessProvider",
                2,
                [
                    "makeURL:",
                    "urlForPath:",
                    "securityScopedURLFromSandboxID:completionHandler:",
                    "transferIdentifier:toDevice:completionHandler:",
                    "copyIdentifier:toDevice:completionHandler:",
                    "copyIdentifier:toDevice:directory:completionHandler:",
                ],
            ),
            (
                "GTFileWriterService",
                HOST_FILE_WRITER_PORT,
                [
                    "initiateTransfer:basePath:fromDevice:options:completionHandler:",
                    "startTransfer:basePath:fromDevice:options:completionHandler:",
                    "startTransfer:basePath:fromDevice:toDirectory:options:completionHandler:",
                    "beginTransferSessionWithFileEntries:basePath:toDevice:options:sessionID:completionHandler:",
                    "writeFileData:sessionID:completionHandler:",
                ],
            ),
            ("GTRemoteDeviceRelay", 4, []),
        ]
        entries = []
        for proto, port, methods in specs:
            sp_uid = add_obj(
                {
                    "$class": sp_cls,
                    "protocolName": enc(proto),
                    "protocolMethods": enc(methods),
                    "servicePort": port,
                    "platform": 1,
                    "deviceUDID": enc(host_udid),
                    "version": 0,
                    "accessLevel": 0,
                }
            )
            entries.append(add_obj({"$class": ps_cls, "serviceProperties": sp_uid, "processInfo": pi_uid}))
        return add_obj({"$class": arr_cls, "NS.objects": entries})

    return encode_nskeyedarchive(build)


def encode_gt_query_capturables(request_id: int) -> bytes:
    """Encode a `GTCaptureQueryCapturables` request."""

    def build(add_obj, add_class, _enc):
        cls = add_class("GTCaptureQueryCapturables", ("GTCaptureRequest", "NSObject"))
        return add_obj({"$class": cls, "requestID": int(request_id)})

    return encode_nskeyedarchive(build)


def encode_gt_capture_descriptor(
    request_id: int,
    *,
    session_id: int = 1,
    frames: int = 1,
    stream_ref: int = 0,
    ignore_unused_resources: bool = False,
    include_backtrace: bool = True,
    suspend_after_capture: bool = False,
    trigger_hits_to_start: int = 0,
) -> bytes:
    """Encode a `GTCaptureDescriptor` request."""

    def build(add_obj, add_class, _enc):
        cls = add_class("GTCaptureDescriptor", ("GTCaptureRequest", "NSObject"))
        return add_obj(
            {
                "$class": cls,
                "requestID": int(request_id),
                "sessionID": int(session_id),
                "triggerHitsToStart": int(trigger_hits_to_start),
                "triggerHitsToEnd": int(frames),
                "countMetalFXHistory": 0,
                "suspendAfterCapture": bool(suspend_after_capture),
                "ignoreUnusedResources": bool(ignore_unused_resources),
                "isToolsCapture": True,
                "includeBacktrace": bool(include_backtrace),
                "streamRef": int(stream_ref),
                "outputURL": plistlib.UID(0),
            }
        )

    return encode_nskeyedarchive(build)


def encode_gt_file_transfer_options(chunk_size: int = 524_288, compression_algorithm: int = 0) -> bytes:
    """Encode `GTFileTransferOptions` (`compressionAlgorithm=0` = uncompressed)."""

    def build(add_obj, add_class, _enc):
        cls = add_class("GTFileTransferOptions", ("NSObject",))
        return add_obj(
            {
                "$class": cls,
                "chunkSize": int(chunk_size),
                "compressionAlgorithm": int(compression_algorithm),
            }
        )

    return encode_nskeyedarchive(build)


def _validate_relative_entry_path(raw_path: str) -> tuple[str, ...]:
    """Validate an incoming GTFileEntry relative path for Windows safety."""
    from .metal import leaf

    norm = str(raw_path or "").strip()
    if not norm or norm.startswith("/") or norm.startswith("\\") or "\\" in norm:
        raise ValueError(f"拒绝无效的跟踪包相对路径: {raw_path!r}")
    parts = tuple(p for p in norm.split("/") if p != "")
    if not parts or len(parts) > MAX_TRANSFER_DEPTH:
        raise ValueError(f"跟踪包路径深度无效: {raw_path!r}")
    if norm.endswith("/") or "//" in norm:
        raise ValueError(f"拒绝无效的跟踪包相对路径: {raw_path!r}")
    return tuple(leaf(part) for part in parts)


def validate_file_entries(entries: list[dict[str, Any]]) -> list[tuple[tuple[str, ...], int]]:
    """Validate a manifest of GTFileEntry records against traversal, reserved names, and collisions."""
    if not isinstance(entries, list) or not entries:
        raise ValueError("设备返回的 .gputrace 文件清单为空")
    if len(entries) > MAX_TRANSFER_FILES:
        raise ValueError(f"跟踪包文件数量超过上限 ({MAX_TRANSFER_FILES})")
    parsed: list[tuple[tuple[str, ...], int]] = []
    seen_casefold: set[tuple[str, ...]] = set()
    dir_prefixes: set[tuple[str, ...]] = set()
    file_paths: set[tuple[str, ...]] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("跟踪包文件清单包含无效条目")
        parts = _validate_relative_entry_path(str(entry.get("path") or ""))
        size = int(entry.get("fileSize", -1))
        if size < 0:
            raise ValueError(f"文件长度无效: {entry.get('path')!r} ({size})")
        folded = tuple(p.casefold() for p in parts)
        if folded in seen_casefold:
            raise ValueError("同一目录有 Windows 无法区分的文件名")
        seen_casefold.add(folded)
        file_paths.add(folded)
        for depth in range(1, len(folded)):
            dir_prefixes.add(folded[:depth])
        parsed.append((parts, size))
    if file_paths & dir_prefixes:
        raise ValueError("跟踪包文件与目录路径冲突")
    return parsed


class FileWriterSession:
    """Safely reassembles streamed `GTFileWriterService` chunks into a `.gputrace` bundle."""

    def __init__(self, entries: list[dict[str, Any]], final_bundle_dir: Path, compression: int = 0):
        self.validated = validate_file_entries(entries)
        self.final_bundle_dir = final_bundle_dir
        self.pending_dir = final_bundle_dir.with_name(final_bundle_dir.name + ".partial")
        self.compression = int(compression)
        self.expected_total = sum(sz for _, sz in self.validated)
        self.idx = 0
        self.written_in_cur = 0
        self.total_written = 0
        self.chunks = 0
        self._cur_fh = None
        self._decompressor = zlib.decompressobj() if self.compression == 1 else None

        if self.final_bundle_dir.exists() or self.pending_dir.exists():
            raise ValueError(f"目标跟踪包已存在: {self.final_bundle_dir}")
        self.final_bundle_dir.parent.mkdir(parents=True, exist_ok=True)
        if shutil.disk_usage(self.final_bundle_dir.parent).free < self.expected_total + DISK_SAFETY_MARGIN:
            raise ValueError("目标磁盘空间不足")
        self.pending_dir.mkdir(parents=False, exist_ok=False)
        self._advance_to_next_nonempty()

    def _open_cur(self):
        parts, _ = self.validated[self.idx]
        target = self.pending_dir.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        return target.open("xb")

    def _advance_to_next_nonempty(self) -> None:
        while self.idx < len(self.validated):
            _, sz = self.validated[self.idx]
            if sz == 0:
                fh = self._open_cur()
                fh.close()
                self.idx += 1
                self.written_in_cur = 0
            else:
                self._cur_fh = self._open_cur()
                self.written_in_cur = 0
                return
        self._cur_fh = None

    def write(self, data: bytes) -> None:
        if not data:
            return
        self.chunks += 1
        if self._decompressor is not None:
            data = self._decompressor.decompress(data)
            if not data:
                return
        mv = memoryview(data)
        pos = 0
        while pos < len(mv):
            if self.idx >= len(self.validated):
                raise ValueError(
                    f"接收到超出清单长度的字节: total={self.total_written + (len(mv) - pos)} > expected={self.expected_total}"
                )
            if self._cur_fh is None:
                self._advance_to_next_nonempty()
                if self._cur_fh is None:
                    raise ValueError("接收到超出清单文件数的多余数据")
            _, sz = self.validated[self.idx]
            rem = sz - self.written_in_cur
            take = min(rem, len(mv) - pos)
            self._cur_fh.write(mv[pos : pos + take])
            pos += take
            self.written_in_cur += take
            self.total_written += take
            if self.written_in_cur >= sz:
                self._cur_fh.close()
                self._cur_fh = None
                self.idx += 1
                self.written_in_cur = 0
                self._advance_to_next_nonempty()

    def finalize(self) -> dict[str, Any]:
        """Verify exact byte and file completion, then atomically publish the `.gputrace` bundle."""
        try:
            if self._decompressor is not None:
                tail = self._decompressor.flush()
                if tail:
                    self.write(tail)
        finally:
            self.close()
        if self.total_written != self.expected_total or self.idx != len(self.validated):
            raise ValueError(
                f"传输不完整，已保留临时目录 {self.pending_dir}: "
                f"bytes={self.total_written}/{self.expected_total}, files={self.idx}/{len(self.validated)}"
            )
        self.pending_dir.rename(self.final_bundle_dir)
        return {
            "path": str(self.final_bundle_dir),
            "bytes": self.total_written,
            "files": len(self.validated),
            "chunks": self.chunks,
        }

    def close(self) -> None:
        if self._cur_fh is not None:
            with contextlib.suppress(Exception):
                self._cur_fh.close()
            self._cur_fh = None


def _extract_capture_objects_from_query_reply(q_resp: dict[str, Any]) -> dict[str, Any]:
    """Normalize `GTMTLCaptureService.query:` replies (handles both single dict and NSArray<GTCaptureResponse>)."""
    raw = q_resp.get("response")
    if isinstance(raw, bytes) and raw.startswith(b"bplist"):
        decoded = decode_nskeyedarchive(raw)
    else:
        decoded = raw
    items = decoded if isinstance(decoded, list) else ([decoded] if isinstance(decoded, dict) else [])
    for item in items:
        if not isinstance(item, dict):
            continue
        inner = item.get("data")
        if isinstance(inner, bytes) and inner.startswith(b"bplist"):
            parsed = decode_nskeyedarchive(inner)
            if isinstance(parsed, dict):
                return parsed
        elif isinstance(inner, dict):
            return inner
    return {}


def _summarize_capture_objects(objs: dict[str, Any]) -> dict[str, Any]:
    """Convert decoded `GTCaptureObjects` into clean JSON-safe structures."""
    if not isinstance(objs, dict):
        return {"devices": [], "commandQueues": [], "metalLayers": [], "captureScopes": []}

    def clean_list(key: str) -> list[dict[str, Any]]:
        out = []
        for entry in objs.get(key) or []:
            if not isinstance(entry, dict):
                continue
            row: dict[str, Any] = {}
            for field in (
                "name",
                "label",
                "streamRef",
                "deviceStreamRef",
                "deviceAddress",
                "queueAddress",
                "layerAddress",
                "scopeAddress",
                "objectID",
            ):
                if field in entry and entry[field] is not None:
                    row[field] = entry[field]
            if not row:
                row = {k: v for k, v in entry.items() if not k.startswith("_") and not isinstance(v, bytes)}
            out.append(row)
        return out

    return {
        "devices": clean_list("devices"),
        "commandQueues": clean_list("commandQueues"),
        "metalLayers": clean_list("metalLayers"),
        "captureScopes": clean_list("captureScopes"),
    }


def select_stream_ref(
    objs: dict[str, Any],
    *,
    boundary: str = "auto",
    explicit_stream_ref: int | None = None,
) -> tuple[int, str]:
    """Pick the capture target streamRef from discovered `GTCaptureObjects`."""
    if explicit_stream_ref is not None:
        return int(explicit_stream_ref), "explicit"
    layers = objs.get("metalLayers") or []
    queues = objs.get("commandQueues") or []
    scopes = objs.get("captureScopes") or []
    devices = objs.get("devices") or []

    def first_ref(items: list[dict[str, Any]]) -> int | None:
        for item in items:
            ref = item.get("streamRef")
            if ref is not None:
                return int(ref)
        return None

    if boundary == "frame":
        if not layers:
            raise ValueError("目标应用未暴露 CAMetalLayer，无法使用 --boundary frame；请改用 --boundary auto 或 command-buffer")
        ref = first_ref(layers)
        return (ref if ref is not None else 0), "metalLayer"
    if boundary == "command-buffer":
        ref = first_ref(queues)
        if ref is None:
            raise ValueError("目标应用未暴露 MTLCommandQueue，无法使用 --boundary command-buffer")
        return ref, "commandQueue"
    if boundary == "scope":
        if not scopes:
            raise ValueError("目标应用未暴露自定义 MTLCaptureScope，请改用 --boundary auto 或 frame")
        ref = first_ref(scopes)
        return (ref if ref is not None else 0), "captureScope"

    # auto: prefer full present-to-present frame via CAMetalLayer (streamRef=0 when layer omits streamRef)
    if layers:
        ref = first_ref(layers)
        return (ref if ref is not None else 0), "metalLayer"
    for items, kind in (
        (scopes, "captureScope"),
        (queues, "commandQueue"),
        (devices, "device"),
    ):
        ref = first_ref(items)
        if ref is not None:
            return ref, kind
    return 0, "default"


class GPUToolsClient:
    """Bidirectional async RemoteXPC client for `com.apple.gputools.remote.agent`."""

    def __init__(
        self,
        xpc: Any,
        dest_dir: Path | None = None,
        *,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        host_udid: str | None = None,
    ):
        self.xpc = xpc
        self.dest_dir = dest_dir
        self.on_progress = on_progress
        self.host_udid = (host_udid or str(uuid.uuid4())).upper()
        self.pending: dict[int, asyncio.Future] = {}
        self.sessions: dict[int, FileWriterSession] = {}
        self.next_session_id = 1
        self.remote_file_writer_port: int | None = None
        self.device_udid: str | None = None
        self._reader_task: asyncio.Task | None = None
        self._handshake_ready = asyncio.Event()
        self._window_event = asyncio.Event()
        self._send_lock = asyncio.Lock()
        self._bg_tasks: set[asyncio.Task] = set()
        self._stream_bufs: dict[int, bytearray] = {}
        self.last_transfer_result: dict[str, Any] | None = None
        self.last_transfer_error: Exception | None = None
        self.latest_capture_objects: dict[str, Any] = {}
        self.capture_objects_ready = asyncio.Event()
        self.progress_events: list[dict[str, Any]] = []

    def start(self) -> None:
        self._reader_task = asyncio.create_task(self._read_loop())

    async def stop(self) -> None:
        for task in list(self._bg_tasks):
            task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)
        if self._reader_task is not None:
            self._reader_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._reader_task
            self._reader_task = None
        for sess in list(self.sessions.values()):
            sess.close()
        self.sessions.clear()

    async def wait_handshake(self, timeout: float = 8.0) -> None:
        await asyncio.wait_for(self._handshake_ready.wait(), timeout=timeout)

    async def _send_bytes(self, stream_id: int, raw: bytes) -> None:
        from hyperframe.frame import DataFrame
        from pymobiledevice3.remote.remotexpc import MAX_OUTBOUND_FRAME_SIZE

        offset = 0
        total = len(raw)
        while offset < total:
            budget = self.xpc._outbound_budget(stream_id)
            while budget == 0:
                self._window_event.clear()
                await asyncio.wait_for(self._window_event.wait(), timeout=30.0)
                budget = self.xpc._outbound_budget(stream_id)
            chunk = raw[offset : offset + min(budget, MAX_OUTBOUND_FRAME_SIZE)]
            await self.xpc._send_frame(DataFrame(stream_id=stream_id, data=chunk))
            offset += len(chunk)

    async def _send_reply(self, msg_id: int, data: dict[str, Any]) -> None:
        from pymobiledevice3.remote.remotexpc import REPLY_CHANNEL
        from pymobiledevice3.remote.xpc_message import XpcFlags, XpcWrapper, _build_xpc_object

        flags = XpcFlags.ALWAYS_SET | XpcFlags.DATA_PRESENT | XpcFlags.REPLY
        wrapper = XpcWrapper(flags=flags, message_id=msg_id, payload=_build_xpc_object(data)).build()
        async with self._send_lock:
            await self._send_bytes(REPLY_CHANNEL, wrapper)

    async def _read_loop(self) -> None:
        from hyperframe.frame import DataFrame, GoAwayFrame, PingFrame, RstStreamFrame, SettingsFrame
        from pymobiledevice3.exceptions import StreamClosedError
        from pymobiledevice3.remote.xpc_message import XpcWrapper, XpcWrapperHeader, decode_xpc_object

        try:
            while True:
                frame = await self.xpc._receive_frame()
                if self.xpc._apply_flow_control_frame(frame):
                    self._window_event.set()
                    if isinstance(frame, SettingsFrame) and "ACK" not in frame.flags:
                        async with self._send_lock:
                            await self.xpc._send_frame(SettingsFrame(flags=["ACK"]))
                    continue
                if isinstance(frame, PingFrame) and "ACK" not in frame.flags:
                    async with self._send_lock:
                        await self.xpc._send_frame(PingFrame(flags=["ACK"], opaque_data=frame.opaque_data))
                    continue
                if isinstance(frame, GoAwayFrame):
                    raise StreamClosedError(f"GOAWAY: {frame}")
                if isinstance(frame, RstStreamFrame):
                    if frame.stream_id in getattr(self.xpc, "_finished_file_transfer_streams", ()):
                        continue
                    raise StreamClosedError(f"RST_STREAM: {frame}")
                if not isinstance(frame, DataFrame):
                    continue
                if frame.body_len > 0:
                    async with self._send_lock:
                        await self.xpc._replenish_receive_window(frame.stream_id, frame.body_len)
                buf = self._stream_bufs.setdefault(frame.stream_id, bytearray())
                buf += frame.data
                while len(buf) >= XpcWrapperHeader.SIZE:
                    hdr = XpcWrapperHeader.parse(buf[: XpcWrapperHeader.SIZE])
                    total = XpcWrapperHeader.SIZE + hdr.size
                    if len(buf) < total:
                        break
                    raw_msg = bytes(buf[:total])
                    del buf[:total]
                    w = XpcWrapper.parse(raw_msg)
                    payload = decode_xpc_object(w.payload) if w.payload else None
                    # IMPORTANT: An empty dict `{}` is a valid void completionHandler reply!
                    if payload is None:
                        continue
                    self._dispatch_message(w, payload)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            for fut in list(self.pending.values()):
                if not fut.done():
                    fut.set_exception(exc)

    def _dispatch_message(self, wrapper: Any, payload: dict[str, Any]) -> None:
        from pymobiledevice3.remote.xpc_message import XpcFlags

        if (wrapper.flags & XpcFlags.WANTING_REPLY) and not (wrapper.flags & XpcFlags.REPLY):
            task = asyncio.create_task(self._handle_server_request(wrapper.message_id, payload))
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)
        elif (wrapper.flags & XpcFlags.REPLY) or (wrapper.message_id in self.pending):
            fut = self.pending.pop(wrapper.message_id, None)
            if fut and not fut.done():
                fut.set_result(payload)
        else:
            self._handle_async_notification(payload)

    def _handle_async_notification(self, payload: dict[str, Any]) -> None:
        if "progress" in payload and isinstance(payload["progress"], bytes):
            with contextlib.suppress(Exception):
                prog = decode_nskeyedarchive(payload["progress"])
                if isinstance(prog, dict):
                    summary = {
                        "captureState": prog.get("captureState"),
                        "capturedCommandsBuffers": prog.get("capturedCommandsBuffers"),
                        "stats": prog.get("stats"),
                    }
                    self.progress_events.append(summary)
                    if self.on_progress is not None:
                        self.on_progress(summary)
        elif "captureObjects" in payload and isinstance(payload["captureObjects"], bytes):
            with contextlib.suppress(Exception):
                objs = decode_nskeyedarchive(payload["captureObjects"])
                if isinstance(objs, dict):
                    self.latest_capture_objects = objs
                    if any(objs.get(k) for k in ("metalLayers", "commandQueues", "captureScopes")):
                        self.capture_objects_ready.set()

    async def _handle_server_request(self, msg_id: int, payload: dict[str, Any]) -> None:
        from pymobiledevice3.remote.xpc_message import XpcUInt64Type
        from .metal import leaf

        if payload.get("_daemon") == 1:
            await self._send_reply(msg_id, {"processInfo": encode_process_info()})
            return

        cmd = payload.get("_cmd")
        if cmd == "allServices":
            await self._send_reply(msg_id, {"returnValue": encode_host_services(self.host_udid)})
            self._handshake_ready.set()
            return

        if cmd in (
            "initiateTransfer:basePath:fromDevice:options:completionHandler:",
            "startTransfer:basePath:fromDevice:options:completionHandler:",
        ):
            session: FileWriterSession | None = None
            sid = self.next_session_id
            self.next_session_id += 1
            try:
                if self.dest_dir is None:
                    raise ValueError("当前会话未配置输出目录，拒绝文件传输")
                if self.remote_file_writer_port is None:
                    raise ValueError("未发现远端 GTFileWriterService 端口")
                entries = decode_nskeyedarchive(payload["fileEntries"]) if "fileEntries" in payload else []
                base_path = str(payload.get("path") or "")
                opts = decode_nskeyedarchive(payload["options"]) if "options" in payload else {}
                raw_name = PurePosixPath(base_path).name or "capture.gputrace"
                if not raw_name.lower().endswith(".gputrace"):
                    raw_name += ".gputrace"
                safe_name = leaf(raw_name)
                out_bundle = self.dest_dir / safe_name
                chunk_size = int(opts.get("chunkSize", 524_288)) if isinstance(opts, dict) else 524_288
                session = FileWriterSession(entries, out_bundle, compression=0)
                self.sessions[sid] = session

                begin_resp = await self.rpc(
                    {
                        "_cmd": "beginTransferSessionWithFileEntries:basePath:toDevice:options:sessionID:completionHandler:",
                        "_port": XpcUInt64Type(self.remote_file_writer_port),
                        "_reply": True,
                        "_flags": XpcUInt64Type(1),
                        "fileEntries": payload["fileEntries"],
                        "path": base_path,
                        "deviceUDID": self.host_udid,
                        "options": encode_gt_file_transfer_options(chunk_size=chunk_size, compression_algorithm=0),
                        "sessionID": XpcUInt64Type(sid),
                    },
                    timeout=300.0,
                )
                err_msg = format_ns_error(begin_resp.get("error"))
                if err_msg:
                    raise ValueError(f"远端文件传输失败: {err_msg}")
                result = session.finalize()
                self.last_transfer_result = result
                reply: dict[str, Any] = {}
                if cmd.startswith("startTransfer"):
                    reply["url"] = encode_nsurl(f"file://{out_bundle.as_posix()}")
                await self._send_reply(msg_id, reply)
            except Exception as exc:
                self.last_transfer_error = exc
                if session is not None:
                    session.close()
                with contextlib.suppress(Exception):
                    await self._send_reply(msg_id, {})
            finally:
                self.sessions.pop(sid, None)
            return

        if cmd == "writeFileData:sessionID:completionHandler:":
            sid = int(payload.get("sessionID", 0))
            chunk = payload.get("data", b"")
            sess = self.sessions.get(sid)
            if sess is not None and chunk:
                try:
                    sess.write(chunk)
                except Exception as exc:
                    self.last_transfer_error = exc
                    sess.close()
            await self._send_reply(msg_id, {})
            return

        await self._send_reply(msg_id, {})

    async def rpc(self, msg: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        from pymobiledevice3.remote.remotexpc import ROOT_CHANNEL
        from pymobiledevice3.remote.xpc_message import create_xpc_wrapper

        fut = asyncio.get_running_loop().create_future()
        async with self._send_lock:
            req_id = self.xpc.next_message_id[ROOT_CHANNEL]
            self.pending[req_id] = fut
            wrapper = create_xpc_wrapper(msg, message_id=req_id, wanting_reply=True)
            self.xpc.next_message_id[ROOT_CHANNEL] = (req_id + 1) | 1
            await self._send_bytes(ROOT_CHANNEL, wrapper)
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        except Exception:
            self.pending.pop(req_id, None)
            raise

    async def all_services(self, timeout: float = 10.0) -> list[dict[str, Any]]:
        from pymobiledevice3.remote.xpc_message import XpcUInt64Type

        resp = await self.rpc({"_cmd": "allServices", "_reply": True, "_flags": XpcUInt64Type(1)}, timeout=timeout)
        if "returnValue" not in resp:
            return []
        decoded = decode_nskeyedarchive(resp["returnValue"])
        return decoded if isinstance(decoded, list) else []

    async def query_device_capabilities(self, caps_port: int) -> dict[str, Any]:
        from pymobiledevice3.remote.xpc_message import XpcUInt64Type

        out: dict[str, Any] = {}
        for cmd, field in (
            ("gpuToolsVersionQuery", "version"),
            ("daemonDeviceCapabilities", "capabilities"),
        ):
            with contextlib.suppress(Exception):
                resp = await self.rpc(
                    {
                        "_cmd": cmd,
                        "_port": XpcUInt64Type(caps_port),
                        "_reply": True,
                        "_flags": XpcUInt64Type(1),
                    },
                    timeout=10.0,
                )
                decoded = decode_reply_fields(resp)
                out[cmd] = decoded.get(field, decoded)
        return out

    async def inferior_environment(
        self, caps_port: int, base_env: dict[str, str] | None = None
    ) -> dict[str, str]:
        """Dynamically fetch device-appropriate GPUToolsCapture launch environment variables."""
        from pymobiledevice3.remote.xpc_message import XpcUInt64Type

        seed = {"METAL_LOAD_INTERPOSER": "1"}
        if base_env:
            seed.update({str(k): str(v) for k, v in base_env.items()})
        launch_dict = encode_nskeyedarchive(lambda _a, _c, enc: enc(seed))
        resp = await self.rpc(
            {
                "_cmd": "inferiorEnvironment:",
                "_port": XpcUInt64Type(caps_port),
                "_reply": True,
                "_flags": XpcUInt64Type(1),
                "launchDictionary": launch_dict,
            },
            timeout=10.0,
        )
        env_raw = resp.get("environment")
        env = decode_nskeyedarchive(env_raw) if isinstance(env_raw, bytes) else {}
        if not isinstance(env, dict):
            env = {}
        merged = {str(k): str(v) for k, v in env.items()}
        merged.setdefault("METAL_LOAD_INTERPOSER", "1")
        return merged

    async def query_capturables(self, cap_port: int, timeout: float = 10.0) -> dict[str, Any]:
        """Query a `GTMTLCaptureService` port for its active capturable Metal objects."""
        from pymobiledevice3.remote.xpc_message import XpcUInt64Type

        nid_resp = await self.rpc(
            {
                "_cmd": "nextRequestID",
                "_port": XpcUInt64Type(cap_port),
                "_reply": True,
                "_flags": XpcUInt64Type(1),
            },
            timeout=timeout,
        )
        if "requestID" not in nid_resp:
            return {}
        req_id = int(nid_resp["requestID"])
        q_resp = await self.rpc(
            {
                "_cmd": "query:",
                "_port": XpcUInt64Type(cap_port),
                "_reply": True,
                "_flags": XpcUInt64Type(1),
                "requestID": XpcUInt64Type(req_id),
                "_batch_requestIDs": [XpcUInt64Type(req_id)],
                "_batch_requestObjs": [encode_gt_query_capturables(req_id)],
            },
            timeout=timeout,
        )
        return _extract_capture_objects_from_query_reply(q_resp)


def _service_port_map(services: list[dict[str, Any]]) -> dict[str, int]:
    ports: dict[str, int] = {}
    for s in services:
        props = s.get("serviceProperties") if isinstance(s, dict) else None
        if isinstance(props, dict) and props.get("protocolName") and props.get("servicePort") is not None:
            ports.setdefault(str(props["protocolName"]), int(props["servicePort"]))
    return ports


def _capture_services(services: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for s in services:
        if not isinstance(s, dict):
            continue
        props = s.get("serviceProperties") or {}
        pinfo = s.get("processInfo") or {}
        if props.get("protocolName") == "GTMTLCaptureService":
            rows.append(
                {
                    "servicePort": int(props.get("servicePort", 0)),
                    "pid": int(pinfo.get("processIdentifier", 0)),
                    "bundleId": str(pinfo.get("bundleIdentifier") or ""),
                    "processName": str(pinfo.get("processName") or ""),
                    "raw": s,
                }
            )
    return rows


async def probe_gputools(
    udid: str | None = None,
    *,
    wireless: bool = False,
    remote_address: tuple[str, int] | None = None,
    bundle_id: str | None = None,
    pid: int | None = None,
) -> dict[str, Any]:
    """Read-only probe of `com.apple.gputools.remote.agent` capabilities and active capturable processes."""
    async with connect_rsd(udid, wireless=wireless, remote_address=remote_address) as (rsd, transport):
        dev_meta = rsd_device_meta(rsd)
        dev_meta["transport"] = transport
        async with rsd.start_remote_service(GPUTOOLS_REMOTE_SERVICE) as xpc:
            client = GPUToolsClient(xpc)
            client.device_udid = dev_meta.get("udid") or getattr(rsd, "udid", None)
            client.start()
            try:
                await client.wait_handshake(timeout=8.0)
                await asyncio.sleep(0.1)
                services = await client.all_services()
                ports = _service_port_map(services)
                caps_port = ports.get("GTDeviceCapabilities")
                caps = await client.query_device_capabilities(caps_port) if caps_port is not None else {}
                inf_env = await client.inferior_environment(caps_port) if caps_port is not None else {}

                active_caps: list[dict[str, Any]] = []
                for entry in _capture_services(services):
                    if bundle_id and entry["bundleId"] != bundle_id:
                        continue
                    if pid is not None and entry["pid"] != int(pid):
                        continue
                    objs = {}
                    with contextlib.suppress(Exception):
                        objs = await client.query_capturables(entry["servicePort"], timeout=5.0)
                    active_caps.append(
                        {
                            "pid": entry["pid"],
                            "bundleId": entry["bundleId"],
                            "processName": entry["processName"],
                            "servicePort": entry["servicePort"],
                            "captureObjects": _summarize_capture_objects(objs),
                        }
                    )
                return {
                    "device": dev_meta,
                    "service": GPUTOOLS_REMOTE_SERVICE,
                    "daemonPorts": ports,
                    "capabilities": caps,
                    "inferiorEnvironment": inf_env,
                    "activeCaptureServices": active_caps,
                }
            finally:
                await client.stop()


async def capture_metal_frame(
    out_dir: Path,
    *,
    udid: str | None = None,
    wireless: bool = False,
    remote_address: tuple[str, int] | None = None,
    bundle_id: str | None = None,
    pid: int | None = None,
    launch: bool = False,
    kill_existing: bool = False,
    quit_after: bool = False,
    frames: int = 1,
    boundary: str = "auto",
    stream_ref: int | None = None,
    ignore_unused_resources: bool = False,
    include_backtrace: bool = True,
    timeout: float = 90.0,
) -> dict[str, Any]:
    """Capture Metal GPU frame(s) via native `com.apple.gputools.remote.agent` and pull `.gputrace`."""
    from pymobiledevice3.remote.xpc_message import XpcUInt64Type
    from pymobiledevice3.services.dvt.instruments.dvt_provider import DvtProvider
    from pymobiledevice3.services.dvt.instruments.process_control import ProcessControl

    if not bundle_id and pid is None:
        raise ValueError("原生 Metal 抓帧需要指定 --bundle-id、--config 或 --pid")
    if frames < 1 or frames > 10:
        raise ValueError("--frames 必须在 1..10 之间")

    launched_pid: int | None = None
    observer_id: int | None = None
    cap_port: int | None = None

    def log_progress(prog: dict[str, Any]) -> None:
        state = prog.get("captureState")
        cbs = prog.get("capturedCommandsBuffers")
        print(f"  [gputools] captureState={state} commandBuffers={cbs}", file=sys.stderr, flush=True)

    async with connect_rsd(udid, wireless=wireless, remote_address=remote_address) as (rsd, transport):
        dev_meta = rsd_device_meta(rsd)
        dev_meta["transport"] = transport
        async with rsd.start_remote_service(GPUTOOLS_REMOTE_SERVICE) as xpc:
            client = GPUToolsClient(xpc, out_dir, on_progress=log_progress)
            client.device_udid = dev_meta.get("udid") or getattr(rsd, "udid", None)
            client.start()
            try:
                await client.wait_handshake(timeout=10.0)
                await asyncio.sleep(0.15)
                services = await client.all_services()
                ports = _service_port_map(services)
                for req_svc in ("GTDeviceCapabilities", "GTURLAccessProvider", "GTFileWriterService"):
                    if req_svc not in ports:
                        raise ValueError(f"设备未暴露 {req_svc} 服务，请确认开发者模式与 DDI 已就绪")
                client.remote_file_writer_port = ports["GTFileWriterService"]
                caps_port = ports["GTDeviceCapabilities"]
                url_port = ports["GTURLAccessProvider"]

                def match_capture_svc(svcs: list[dict[str, Any]], expect_pid: int | None = None):
                    for entry in _capture_services(svcs):
                        if expect_pid is not None and entry["pid"] != expect_pid:
                            continue
                        if pid is not None and entry["pid"] == int(pid):
                            return entry
                        if bundle_id and entry["bundleId"] == bundle_id:
                            return entry
                    return None

                async with DvtProvider(rsd) as dvt, ProcessControl(dvt) as pc:
                    try:
                        if pid is not None:
                            await resolve_pid_info(dvt, int(pid))

                        cap_svc = match_capture_svc(services)
                        if cap_svc is not None and kill_existing and bundle_id:
                            cap_svc = None

                        if cap_svc is None:
                            if pid is not None:
                                raise ValueError(
                                    f"PID {pid} 未注册 GTMTLCaptureService（未加载 GPUToolsCapture 捕获层）。"
                                    "请改用 --bundle-id <id> --launch（若应用已在运行可追加 --kill-existing）。"
                                )
                            assert bundle_id is not None
                            existing_pid = await pc.process_identifier_for_bundle_identifier(bundle_id)
                            if existing_pid and existing_pid > 0:
                                if not kill_existing:
                                    raise ValueError(
                                        f"应用 {bundle_id} (PID {existing_pid}) 已在运行但未加载 Metal 捕获层，"
                                        "默认不会强制重启。如需重启并注入捕获层，请追加 --launch --kill-existing。"
                                    )
                                if not launch:
                                    raise ValueError("使用 --kill-existing 重启应用时请同时指定 --launch")
                                print(
                                    f"正在停止未加载捕获层的旧进程 PID {existing_pid}...",
                                    file=sys.stderr,
                                    flush=True,
                                )
                                await pc.kill(existing_pid)
                                await asyncio.sleep(0.5)
                            elif not launch:
                                raise ValueError(
                                    f"目标应用 {bundle_id} 未运行。请追加 --launch 自动注入捕获层并冷启动。"
                                )

                            inf_env = await client.inferior_environment(caps_port)
                            print(
                                f"正在使用设备动态 GPUToolsCapture 环境启动 {bundle_id}...",
                                file=sys.stderr,
                                flush=True,
                            )
                            launched_pid = await pc.launch(
                                bundle_id=bundle_id,
                                environment=inf_env,
                                kill_existing=bool(kill_existing),
                                start_suspended=False,
                            )
                            if not launched_pid or launched_pid <= 0:
                                raise ValueError(f"启动应用 {bundle_id} 失败")

                            poll_deadline = asyncio.get_running_loop().time() + min(float(timeout), 30.0)
                            poll_idx = 0
                            while asyncio.get_running_loop().time() < poll_deadline:
                                await asyncio.sleep(0.5)
                                poll_idx += 1
                                cur_pid = await pc.process_identifier_for_bundle_identifier(bundle_id)
                                svcs = await client.all_services()
                                cap_svc = match_capture_svc(svcs, expect_pid=int(launched_pid))
                                if cap_svc is None:
                                    cap_svc = match_capture_svc(svcs)
                                if cap_svc is not None:
                                    break
                                if cur_pid == 0 and poll_idx >= 3:
                                    raise ValueError(
                                        f"应用 {bundle_id} (PID {launched_pid}) 在注册 Metal 捕获服务前已退出。"
                                        "请确认该应用包含调试签名 (get-task-allow=true) 且启动未崩溃。"
                                    )
                            if cap_svc is None:
                                raise ValueError(
                                    f"等待 {bundle_id} 注册 GTMTLCaptureService 超时。"
                                    "请确认目标为可调试应用 (get-task-allow=true) 且已初始化 Metal。"
                                )

                        cap_port = cap_svc["servicePort"]
                        target_pid = cap_svc["pid"]
                        target_bid = cap_svc["bundleId"] or bundle_id or ""
                        print(
                            f"已连接 GTMTLCaptureService (PID {target_pid}, port={cap_port})，等待可捕获 Metal 对象...",
                            file=sys.stderr,
                            flush=True,
                        )

                        # Register observer for captureObjects & real-time progress
                        obs_resp = await client.rpc(
                            {
                                "_cmd": "registerObserver:",
                                "_port": XpcUInt64Type(cap_port),
                                "_reply": True,
                                "_flags": XpcUInt64Type(1),
                                "_replyStreamId": XpcUInt64Type(9001),
                            },
                            timeout=10.0,
                        )
                        if "observerId" in obs_resp:
                            observer_id = int(obs_resp["observerId"])

                        # Wait for capturable Metal objects via observer or query: fallback
                        wait_budget = min(max(float(timeout) * 0.35, 10.0), 30.0)
                        try:
                            await asyncio.wait_for(client.capture_objects_ready.wait(), timeout=wait_budget)
                        except asyncio.TimeoutError:
                            pass

                        objs = client.latest_capture_objects
                        if not any(objs.get(k) for k in ("metalLayers", "commandQueues", "captureScopes")):
                            objs = await client.query_capturables(cap_port, timeout=10.0)
                        # Give newly launched Metal apps a short settle window if we just cold-launched
                        if launched_pid is not None:
                            await asyncio.sleep(2.0)
                            if client.latest_capture_objects:
                                objs = client.latest_capture_objects

                        chosen_ref, chosen_kind = select_stream_ref(
                            objs, boundary=boundary, explicit_stream_ref=stream_ref
                        )
                        nid_resp = await client.rpc(
                            {
                                "_cmd": "nextRequestID",
                                "_port": XpcUInt64Type(cap_port),
                                "_reply": True,
                                "_flags": XpcUInt64Type(1),
                            },
                            timeout=10.0,
                        )
                        if "requestID" not in nid_resp:
                            raise ValueError(f"获取捕获 requestID 失败: {decode_reply_fields(nid_resp)}")
                        req_id = int(nid_resp["requestID"])

                        print(
                            f"正在抓取 {frames} 帧 Metal GPU Trace (streamRef={chosen_ref:#x}, kind={chosen_kind})...",
                            file=sys.stderr,
                            flush=True,
                        )
                        desc_blob = encode_gt_capture_descriptor(
                            req_id,
                            session_id=1,
                            frames=frames,
                            stream_ref=chosen_ref,
                            ignore_unused_resources=ignore_unused_resources,
                            include_backtrace=include_backtrace,
                            suspend_after_capture=False,
                        )
                        cap_resp = await client.rpc(
                            {
                                "_cmd": "startWithDescriptor:completionHandler:",
                                "_port": XpcUInt64Type(cap_port),
                                "_reply": True,
                                "_flags": XpcUInt64Type(1),
                                "descriptor": desc_blob,
                            },
                            timeout=max(float(timeout), 30.0),
                        )

                        top_err = format_ns_error(cap_resp.get("error"))
                        if top_err:
                            raise ValueError(f"Metal 抓帧失败: {top_err}")

                        archive_url: str | None = None
                        raw_resp = cap_resp.get("response")
                        if isinstance(raw_resp, bytes) and raw_resp.startswith(b"bplist"):
                            cresp = decode_nskeyedarchive(raw_resp)
                            if isinstance(cresp, dict):
                                inner_err = format_ns_error(cresp.get("error"))
                                if inner_err:
                                    raise ValueError(f"Metal 抓帧返回错误: {inner_err}")
                                inner_data = cresp.get("data")
                                if isinstance(inner_data, bytes) and inner_data.startswith(b"bplist"):
                                    inner = decode_nskeyedarchive(inner_data)
                                    if isinstance(inner, dict):
                                        url_obj = inner.get("archiveURL")
                                        if isinstance(url_obj, dict):
                                            archive_url = str(url_obj.get("relative") or "")
                                        elif url_obj:
                                            archive_url = str(url_obj)

                        if not archive_url:
                            raise ValueError(
                                f"抓帧未返回 archiveURL（目标可能未在当前窗口提交 Metal 帧）: {decode_reply_fields(cap_resp)}"
                            )

                        print(f"抓帧完成，正在通过 RemoteXPC 拉取 .gputrace ({archive_url})...", file=sys.stderr, flush=True)
                        out_dir.mkdir(parents=True, exist_ok=False)
                        t_resp = await client.rpc(
                            {
                                "_cmd": "transferIdentifier:toDevice:completionHandler:",
                                "_port": XpcUInt64Type(url_port),
                                "_reply": True,
                                "_flags": XpcUInt64Type(1),
                                "identifier": encode_nsurl(archive_url),
                                "deviceUDID": client.host_udid,
                            },
                            timeout=max(float(timeout) * 2.0, 180.0),
                        )
                        t_err = format_ns_error(t_resp.get("error"))
                        if t_err:
                            raise ValueError(f"拉取 .gputrace 失败: {t_err}")
                        if client.last_transfer_error is not None:
                            raise ValueError(f"写入本地 .gputrace 失败: {client.last_transfer_error}") from client.last_transfer_error
                        if client.last_transfer_result is None:
                            raise ValueError("设备未发送 .gputrace 文件数据")

                        return {
                            "method": "gputools",
                            "device": dev_meta,
                            "target": {
                                "bundleId": target_bid,
                                "pid": target_pid,
                                "processName": cap_svc["processName"],
                                "launched": launched_pid is not None,
                            },
                            "capture": {
                                "frames": frames,
                                "boundary": boundary,
                                "streamRef": chosen_ref,
                                "streamKind": chosen_kind,
                                "ignoreUnusedResources": bool(ignore_unused_resources),
                                "includeBacktrace": bool(include_backtrace),
                                "archiveURL": archive_url,
                                "progressEvents": client.progress_events,
                            },
                            "captureObjects": _summarize_capture_objects(objs),
                            "download": client.last_transfer_result,
                        }
                    finally:
                        if observer_id is not None and cap_port is not None:
                            with contextlib.suppress(Exception):
                                await client.rpc(
                                    {
                                        "_cmd": "deregisterObserver:",
                                        "_port": XpcUInt64Type(cap_port),
                                        "_reply": True,
                                        "_flags": XpcUInt64Type(1),
                                        "observerId": XpcUInt64Type(observer_id),
                                    },
                                    timeout=3.0,
                                )
                        if quit_after and launched_pid is not None:
                            with contextlib.suppress(Exception):
                                await pc.kill(launched_pid)
                                await asyncio.sleep(0.3)
            finally:
                await client.stop()
