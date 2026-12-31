"""Metal GPU 抓帧、拉取、设备探测与离线 `.gputrace` 分析。

保留既有 USB 沙盒 `list` / `pull` 与 UE `r.CaptureMetal 1` 路径兼容，同时新增：
- `probe`: 通过 iOS 17+ `com.apple.gputools.remote.agent` 只读探测设备抓帧能力与活跃进程
- `capture` (原生 `gputools` 路径): 无需 `MetalCaptureEnabled=true`、跨引擎(UE/Unity/原生 Metal)、支持 USB/无线 RSD 与 RemoteXPC 直接流式拉取 `.gputrace`
- `inspect`: 100% 离线解析 `.gputrace` 并导出 JSON/CSV/PNG 预览与交互式 HTML 报告
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import ntpath
from pathlib import Path, PureWindowsPath
import shutil
import sys

from ..session import lockdown_context
from . import gputools_xpc, gputrace
from .target import (
    device,
    instruments,
    parse_remote_address,
    resolve_bundle_usb,
    target_config,
    usb_device_meta,
)


def directories(project, directory=None):
    if directory is not None:
        parts = directory.split("/")
        if parts[0] not in ("Documents", "Library", "tmp") or len(parts) > 16:
            raise ValueError("请从目标沙盒内的 Documents、Library 或 tmp 指定相对目录")
        return ("/".join(leaf(part) for part in parts),)
    project = leaf(project)
    return (
        f"Library/{project}/Saved/Profiling/MetalCapture",
        f"Documents/{project}/Saved/Profiling/MetalCapture",
        f"Library/Caches/{project.lower()}/saved/profiling/metalcapture",
    )


def leaf(value):
    reserved = getattr(ntpath, "isreserved", None)
    if (
        not value
        or value in (".", "..")
        or any(s in value for s in '/\\:*?"<>|')
        or any(ord(s) < 32 for s in value)
        or value.rstrip(". ") != value
        or (reserved(value) if reserved else PureWindowsPath(value).is_reserved())
    ):
        raise ValueError("拒绝无效的文件名")
    return value


def kind(st):
    t = st.get("st_ifmt")
    if t not in ("S_IFDIR", "S_IFREG") or st.get("LinkTarget"):
        raise ValueError("仅支持常规文件和目录")
    return t


async def traces(afc, roots):
    entries = []
    for directory in roots:
        current = ""
        for part in directory.split("/"):
            current = current + "/" + part if current else part
            if not await afc.exists(current):
                break
            if kind(await afc.stat(current)) != "S_IFDIR":
                raise ValueError("捕获路径不是目录")
        else:
            for name in await afc.listdir(directory):
                if name.lower().endswith(".gputrace"):
                    path = directory + "/" + leaf(name)
                    kind(await afc.stat(path))
                    entries.append(path)
    return sorted(entries)


async def inventory(afc, root):
    # A .gputrace may be a package directory. Refuse links and Windows name collisions.
    files = {}

    async def descend(path, depth):
        if depth > 16 or len(files) >= 10000:
            raise ValueError("跟踪包超出目录或文件数量限制")
        st = await afc.stat(path)
        if kind(st) == "S_IFREG":
            size = int(st["st_size"])
            if size < 0:
                raise ValueError("文件长度无效")
            files[path] = (size, str(st.get("st_mtime")))
        else:
            files[path] = None
            names = await afc.listdir(path)
            if len({leaf(n).casefold() for n in names}) != len(names):
                raise ValueError("同一目录有 Windows 无法区分的文件名")
            for n in sorted(names):
                await descend(path + "/" + n, depth + 1)

    await descend(root, 0)
    return files


async def pull(afc, source, out):
    items = await inventory(afc, source)
    total = sum(r[0] for r in items.values() if r)
    if not total:
        raise ValueError("跟踪文件为空，请等应用完成捕获")
    out.mkdir(parents=True, exist_ok=False)
    if shutil.disk_usage(out).free < total + 64 * 1024**2:
        raise ValueError("目标磁盘空间不足")
    label = leaf(source.rsplit("/", 1)[-1])
    pending = out / (label + ".partial")
    for path, entry in items.items():
        local = pending if path == source else pending.joinpath(*path[len(source) + 1 :].split("/"))
        if entry is None:
            local.mkdir()
            continue
        left = entry[0]
        digest = hashlib.sha1(usedforsecurity=False)  # AFC GET_FILE_HASH
        with local.open("xb") as dst:
            h = await afc.fopen(path, "r")
            try:
                while left:
                    buf = await afc.fread(h, min(left, 1024 * 1024))
                    if not buf or len(buf) > left:
                        raise ValueError("设备数据长度变化，保留本地临时文件")
                    digest.update(buf)
                    dst.write(buf)
                    left -= len(buf)
            finally:
                await afc.fclose(h)
        if digest.digest() != await afc.get_file_hash(path):
            raise ValueError("传输前后内容不一致，保留本地临时文件")
    if items != await inventory(afc, source):
        raise ValueError("读取期间跟踪包发生变化，保留本地临时文件")
    pending.rename(out / label)
    return {"path": str(out / label), "bytes": total, "files": sum(v is not None for v in items.values())}


async def request_frame(pc, bid):
    pid = await pc.process_identifier_for_bundle_identifier(bid)
    if pid and pid > 0:
        raise ValueError("目标已在运行，不会重启。可在游戏内执行 r.CaptureMetal 1，随后用 list 和 pull。")
    pid = await pc.launch(
        bundle_id=bid, arguments=['-ExecCmds="r.CaptureMetal 1"'], kill_existing=False, start_suspended=False
    )
    if not pid or pid <= 0:
        raise ValueError("启动失败，没有开始等待捕获。")
    return pid


async def captured_path(afc, existing, pc, bid, pid, roots):
    last = None
    stable = 0
    while True:
        await asyncio.sleep(1)
        if await pc.process_identifier_for_bundle_identifier(bid) != pid:
            raise ValueError("目标进程已变更，未自动取回文件。")
        new = set(await traces(afc, roots)) - set(existing)
        if len(new) > 1:
            raise ValueError("出现多份新跟踪文件，请用 list 和 pull 指定。")
        if not new:
            last, stable = None, 0
            continue
        path = next(iter(new))
        listing = await inventory(afc, path)
        if not any(row and row[0] for row in listing.values()):
            last, stable = None, 0
            continue
        stable = stable + 1 if last == listing else 0
        last = listing
        if stable >= 2:
            return path


def resolve_capture_method(args) -> str:
    """Resolve `metal capture` method (`gputools` vs legacy `ue`) while preserving historical CLI behavior."""
    method = getattr(args, "method", "auto") or "auto"
    if method in ("gputools", "ue"):
        return method
    native_flags = (
        getattr(args, "pid", None) is not None,
        bool(getattr(args, "launch", False)),
        bool(getattr(args, "kill_existing", False)),
        bool(getattr(args, "quit_after", False)),
        int(getattr(args, "frames", 1) or 1) != 1,
        (getattr(args, "boundary", "auto") or "auto") != "auto",
        getattr(args, "stream_ref", None) is not None,
        bool(getattr(args, "ignore_unused_resources", False)),
        bool(getattr(args, "no_backtrace", False)),
        bool(getattr(args, "inspect", False)),
        bool(getattr(args, "wireless", False)),
        bool(getattr(args, "remote_address", None)),
        getattr(args, "timeout", None) is not None,
    )
    if any(native_flags):
        return "gputools"
    if getattr(args, "project", None) is not None or getattr(args, "directory", None) is not None:
        return "ue"
    if getattr(args, "config", None) is not None:
        return "ue"
    return "gputools"


def _format_probe_text(info: dict) -> str:
    dev = info.get("device") or {}
    lines = [
        f"设备: {dev.get('productType') or 'iOS Device'}  iOS {dev.get('ios') or '?'} "
        f"({dev.get('osbuild') or '?'})  [{dev.get('transport') or ''}]",
        f"服务: {info.get('service')}  端口={info.get('daemonPorts') or {}}",
    ]
    ver = (info.get("capabilities") or {}).get("gpuToolsVersionQuery")
    if isinstance(ver, dict):
        lines.append(f"GPUTools 版本: {ver}")
    inf_env = info.get("inferiorEnvironment") or {}
    if inf_env:
        lines.append(f"动态注入环境键: {', '.join(sorted(inf_env.keys()))}")
    active = info.get("activeCaptureServices") or []
    if not active:
        lines.append("当前活跃的 GTMTLCaptureService 进程: 无（可使用 `metal capture --bundle-id <id> --launch` 注入并抓帧）")
    else:
        lines.append(f"当前活跃的 GTMTLCaptureService 进程 ({len(active)}):")
        for svc in active:
            objs = svc.get("captureObjects") or {}
            lines.append(
                f"  - PID {svc.get('pid')}  {svc.get('bundleId') or svc.get('processName')} "
                f"(port={svc.get('servicePort')})  devices={len(objs.get('devices') or [])} "
                f"layers={len(objs.get('metalLayers') or [])} queues={len(objs.get('commandQueues') or [])} "
                f"scopes={len(objs.get('captureScopes') or [])}"
            )
            for layer in objs.get("metalLayers") or []:
                ref = layer.get("streamRef")
                lines.append(f"      CAMetalLayer: {layer.get('label') or layer.get('name') or 'default'} streamRef={hex(ref) if isinstance(ref, int) else ref}")
            for q in objs.get("commandQueues") or []:
                ref = q.get("streamRef")
                lines.append(f"      MTLCommandQueue: {q.get('label') or q.get('name') or 'default'} streamRef={hex(ref) if isinstance(ref, int) else ref}")
    return "\n".join(lines)


async def _run_probe(args) -> None:
    remote_addr = parse_remote_address(getattr(args, "remote_address", None))
    wireless = bool(getattr(args, "wireless", False) or remote_addr is not None)
    bid = getattr(args, "bundle_id", None)
    udid = getattr(args, "udid", None)
    if getattr(args, "config", None) is not None:
        cfg = target_config(args.config, stacks=False)
        bid = cfg["installed_bundle_id"]
        udid = udid or cfg.get("udid")
    info = await gputools_xpc.probe_gputools(
        udid,
        wireless=wireless,
        remote_address=remote_addr,
        bundle_id=bid,
        pid=getattr(args, "pid", None),
    )
    if getattr(args, "out", None):
        args.out.mkdir(parents=True, exist_ok=False)
        (args.out / "metal-probe.json").write_text(
            json.dumps(info, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print("已保存", args.out)
    elif getattr(args, "as_json", False):
        print(json.dumps(info, ensure_ascii=False, indent=2))
    else:
        print(_format_probe_text(info))


def _run_inspect(args) -> None:
    trace_path = getattr(args, "trace_path", None) or getattr(args, "trace", None)
    if not trace_path:
        raise ValueError("inspect 需要指定 .gputrace 目录路径")
    res = gputrace.export_gputrace_report(Path(trace_path), Path(args.out))
    if getattr(args, "as_json", False):
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        frame = res["frame"]
        dev = res["device"]
        print(
            f"已解析 .gputrace: {Path(trace_path).name}  "
            f"GPU={dev.get('gpuName') or '?'}  iOS {dev.get('iosVersion') or '?'}"
        )
        print(
            f"  CommandBuffers={frame['commandBufferCount']}  Passes={frame['passCount']}  "
            f"Draws={frame['drawCallCount']}  Dispatches={frame['dispatchCount']}  "
            f"Triangles={frame['triangleCount']}  Textures={frame['textureCount']}  "
            f"Buffers={frame['bufferCount']}  Shaders(Used/Total)={frame['usedShaderCount']}/{frame['shaderFunctionCount']}"
        )
        print(f"  报告目录: {res['outDir']}")
        print(f"  HTML 报告: {res['reportHtml']}")
        if res["previews"]:
            print(f"  帧预览图: {', '.join(p['file'] for p in res['previews'])}")


async def _run_gputools_capture(args) -> None:
    remote_addr = parse_remote_address(getattr(args, "remote_address", None))
    wireless = bool(getattr(args, "wireless", False) or remote_addr is not None)
    bid = getattr(args, "bundle_id", None)
    udid = getattr(args, "udid", None)
    if getattr(args, "config", None) is not None:
        cfg = target_config(args.config, stacks=False)
        bid = cfg["installed_bundle_id"]
        udid = udid or cfg.get("udid")
    dest = Path(args.out)
    result = await gputools_xpc.capture_metal_frame(
        dest,
        udid=udid,
        wireless=wireless,
        remote_address=remote_addr,
        bundle_id=bid,
        pid=getattr(args, "pid", None),
        launch=bool(getattr(args, "launch", False)),
        kill_existing=bool(getattr(args, "kill_existing", False)),
        quit_after=bool(getattr(args, "quit_after", False)),
        frames=int(getattr(args, "frames", 1) or 1),
        boundary=str(getattr(args, "boundary", "auto") or "auto"),
        stream_ref=getattr(args, "stream_ref", None),
        ignore_unused_resources=bool(getattr(args, "ignore_unused_resources", False)),
        include_backtrace=not bool(getattr(args, "no_backtrace", False)),
        timeout=float(getattr(args, "timeout", None) or 90.0),
    )
    if getattr(args, "inspect", False):
        trace_path = Path(result["download"]["path"])
        result["inspect"] = gputrace.export_gputrace_report(trace_path, dest / "report")
    print(json.dumps(result, ensure_ascii=False, indent=2))


async def main(args):
    if args.action == "probe":
        await _run_probe(args)
        return
    if args.action == "inspect":
        _run_inspect(args)
        return
    if args.action == "capture" and resolve_capture_method(args) == "gputools":
        await _run_gputools_capture(args)
        return

    # Historical USB HouseArrest path for `list`, `pull`, and legacy UE `capture` (`r.CaptureMetal 1`)
    if args.config is not None:
        cfg = target_config(args.config, stacks=False)
        if getattr(args, "udid", None):
            cfg["udid"] = args.udid
        roots = directories(args.project if args.project is not None else cfg["executable"], args.directory)
        u, version, flag = await device(cfg)
    else:
        meta = await usb_device_meta(getattr(args, "udid", None))
        u = meta["udid"]
        version = meta["ios"]
        cfg = await resolve_bundle_usb(u, args.bundle_id)
        flag = cfg["metalFlag"]
        roots = directories(args.project if args.project is not None else cfg["executable"], args.directory)
    if args.action == "capture" and flag is not True:
        raise ValueError("未确认 MetalCaptureEnabled=true，未启动应用。需要打包时启用该选项的测试版。")
    from pymobiledevice3.services.house_arrest import HouseArrestService

    dest = args.out
    async with lockdown_context(u, autopair=False) as lc:
        async with await HouseArrestService.create(
            lc, cfg["installed_bundle_id"], documents_only=False
        ) as afc:
            files = await traces(afc, roots)
            meta = {"iOS": version, "MetalCaptureEnabled": flag, "traces": files}
            if args.action == "pull":
                candidates = [p for p in files if p.rsplit("/", 1)[1] == args.name]
                if len(candidates) != 1:
                    raise ValueError("需要唯一、完整的已列出 .gputrace 文件名")
                meta["download"] = await pull(afc, candidates[0], dest)
                if getattr(args, "inspect", False):
                    meta["inspect"] = gputrace.export_gputrace_report(
                        Path(meta["download"]["path"]), Path(dest) / "report"
                    )
            elif args.action == "capture":
                bid = cfg["installed_bundle_id"]
                async with instruments(u) as (_, pc):
                    pid = await request_frame(pc, bid)
                    print(f"已请求 PID {pid} 在启动时捕获一帧，等待新文件。", file=sys.stderr, flush=True)
                    try:
                        source = await asyncio.wait_for(captured_path(afc, files, pc, bid, pid, roots), 75)
                    except TimeoutError as exc:
                        raise ValueError(
                            "未等到稳定的新文件。请检查运行时 GPU 捕获支持及 r.CaptureMetal 日志。"
                        ) from exc
                meta["download"] = await pull(afc, source, dest)
                if getattr(args, "inspect", False):
                    meta["inspect"] = gputrace.export_gputrace_report(
                        Path(meta["download"]["path"]), Path(dest) / "report"
                    )
            print(json.dumps(meta, ensure_ascii=False, indent=2))
