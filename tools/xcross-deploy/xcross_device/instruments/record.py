"""Windows iOS performance recording and offline Mach-O symbolication."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
from datetime import datetime
import json
from pathlib import Path
import queue
import subprocess
import time
from typing import Any

from ..doctor import find_llvm_tool
from .target import device, image, instruments, running, target_config
from . import metrics, scheduling, timeline

TIMER_FILTERS = {0x07FF0000, 0x1FFF0000}
TRACE_LIMIT = 96 * 1024**2


class StreamBuffer(queue.Queue):
    """The tap feeds raw, machine-wide events. Never persist them."""

    size_bytes = 0
    scheduler: scheduling.Filter | None = None

    def put(self, item, *a, **kw):
        if isinstance(item, bytes):
            if self.scheduler:
                item = self.scheduler.select(item)
                if not item:
                    return
            self.size_bytes += len(item)
            if self.size_bytes > TRACE_LIMIT:
                raise ValueError("临时事件缓存达到限制，请缩短录制或增加采样间隔")
        return super().put(item, *a, **kw)


def get_task(shot, pid, uuid):
    tasks = shot["task_snapshots"]
    task = tasks.get(pid) or tasks.get(str(pid))
    if not task:
        raise ValueError("快照中没有目标 PID，请确认应用仍在前台运行")
    if uuid is None:
        return task, 0
    matches = [m for m in task.get("dyld_load_info", []) if str(m["imageUUID"]).upper() == uuid]
    if len(matches) != 1:
        raise ValueError("目标进程未加载配置中的 UUID，拒绝套用其他构建的符号")
    return task, int(matches[0]["imageLoadAddress"])


def ranges_for(task, cache, cfg, base):
    """Only known images, using UUIDs for the app and build-matched DeviceSupport for shared libraries."""
    ranges = [(base, base + cfg["span"], cfg["base"], cfg["dwarf"])]
    loaded = {str(m["imageUUID"]).upper(): int(m["imageLoadAddress"]) for m in task.get("dyld_load_info", [])}
    if "frameworks" in cfg:
        for folder in cfg["frameworks"].glob("*.framework"):
            path = folder / folder.stem
            if path.is_file():
                try:
                    uuid, vmaddr, size = image(path)
                except (ValueError, OSError):
                    continue
                if uuid in loaded:
                    addr = loaded[uuid]
                    ranges.append((addr, addr + size, vmaddr, path))
    support = cfg.get("device_support")
    if support and support.name == cfg.get("osbuild") and cache and cache.get("imageLoadAddress") is not None:
        root = support / "Symbols"
        paths = list((root / "usr/lib/system").glob("*.dylib"))
        paths.extend(
            root / "usr/lib" / f"{lib}.dylib"
            for lib in (
                "libobjc.A",
                "libc++.1",
                "libc++abi",
                "libdispatch",
                "libz.1",
                "libcompression",
                "libicucore.A",
                "libSystem.B",
                "libMobileGestalt",
                "libsqlite3",
            )
        )
        for group, names in (
            (
                "Frameworks",
                "Metal Foundation CoreFoundation QuartzCore Accelerate AVFoundation CoreAudio AudioToolbox MetalKit IOSurface Security CoreGraphics CoreText CFNetwork UIKit IOKit",
            ),
            (
                "PrivateFrameworks",
                "UIKitCore AudioToolboxCore GraphicsServices MetalTools MetalPerformanceShadersGraph IOAccelerator CoreServicesInternal AppleMetalGLRenderer",
            ),
        ):
            paths.extend(
                root / "System/Library" / group / (name + ".framework") / name for name in names.split()
            )
        for folder in (root / "System/Library/Extensions").glob("AGXMetal*.bundle"):
            paths.append(folder / folder.stem)
        slide = int(cache["imageLoadAddress"])
        for path in paths:
            if path.is_file():
                try:
                    _, vmaddr, size = image(path)
                except (OSError, ValueError):
                    continue
                if vmaddr:
                    ranges.append((vmaddr + slide, vmaddr + slide + size, vmaddr, path))
    ranges.sort(key=lambda r: r[0])
    return ranges


def user_pcs(event, pid):
    """Validate each kperf event independently, including the emitting thread."""
    info = event.th_info
    if not event.cs_frames or info is None or info.pid != pid or info.tid != event.ktraces[0].tid:
        return ()
    flags = {f.name for f in event.cs_flags or []}
    if not {"CALLSTACK_VALID", "CALLSTACK_64BIT"} <= flags or "CALLSTACK_KERNEL" in flags:
        return ()
    if not any(s.name == "KPERF_TI_RUNNING" for s in info.runmode):
        return ()
    # XNU osfmk/kperf/callstack.c kperf_ucallstack_sample/callstack_fixup_user
    # appends the saved LR to the synchronous frames, even if it is zero.
    # It is fixup data, not a parent of thread_start. Do not invent an edge.
    return event.cs_frames[:-1]


def parse_samples(stream, clock, task, cache, cfg, pid, base, start, duration):
    from bisect import bisect_right
    from pykdebugparser.pykdebugparser import PyKdebugParser
    from pykdebugparser.trace_handlers.perf import PerfEvent

    ranges = ranges_for(task, cache, cfg, base)
    starts = [r[0] for r in ranges]
    p: Any = PyKdebugParser()
    for key in ("numer", "denom", "mach_absolute_time", "usecs_since_epoch", "timezone"):
        setattr(p, key, clock[key])
    scale = clock["numer"] / clock["denom"] / 1e6
    labels = {
        int(k): str(v.get("pth_name") or v.get("dispatch_queue_label") or "")
        for k, v in task.get("thread_snapshots", {}).items()
    }
    result = []
    for event in p.traces(stream):
        if not isinstance(event, PerfEvent):
            continue
        pcs = user_pcs(event, pid)
        if not pcs:
            continue
        ts = (event.ktraces[0].timestamp - start) * scale
        if not 0 <= ts <= duration * 1000:
            continue
        frames = []
        for j, address in enumerate(pcs):
            if not address:
                continue
            # On arm64, a saved return address points past the calling instruction.
            pc = address - (4 if j else 0)
            idx = bisect_right(starts, pc) - 1
            if idx >= 0 and pc < ranges[idx][1]:
                lo, _, addr, path = ranges[idx]
                frames.append((path, pc - lo + addr))
            elif not frames or frames[-1] is not None:
                frames.append(None)
        if frames:
            result.append((round(ts, 3), event.ktraces[0].tid, frames[::-1]))
    result.sort(key=lambda r: r[0])
    return result, {str(t): labels.get(t, "") for t in {s[1] for s in result}}


def thread_snapshot(task):
    from pymobiledevice3.services.dvt.instruments.stackshot import THREAD_STATES, THREAD_QOS

    rows = []
    for tid, item in task.get("thread_snapshots", {}).items():
        fields = item.get("thread_snapshot", {})
        state = fields.get("ths_state", 0)
        rows.append(
            {
                "tid": int(tid),
                "name": item.get("pth_name") or item.get("dispatch_queue_label") or "",
                "states": [text for bit, text in THREAD_STATES.items() if state & bit],
                "qos": THREAD_QOS.get(fields.get("ths_eqos")),
                "priority": fields.get("ths_sched_priority"),
            }
        )
    return rows


async def record(cfg, args):
    from pymobiledevice3.services.dvt.instruments.core_profile_session_tap import CoreProfileSessionTap
    from pymobiledevice3.services.dvt.instruments.graphics import Graphics
    from pymobiledevice3.services.dvt.instruments.sysmontap import Sysmontap

    udid, osversion, metal = await device(cfg)
    bid = cfg["installed_bundle_id"]
    data: dict[str, Any] = {
        "ios": osversion,
        "stackFormat": "arm64-kperf-running-v1",
        "app": cfg["executable"],
        "build": cfg["build_number"],
        "pid": None,
        "metalFlag": metal,
        "duration": args.seconds,
        "interval": args.sample_ms if not args.counters_only else None,
        "cpu": [],
        "graphics": [],
        "warnings": [],
    }
    raw = StreamBuffer()
    async with instruments(udid) as (dvt, pc):
        pid = await running(pc, bid, args)
        data["pid"] = pid
        async with contextlib.AsyncExitStack() as ctx:
            before = time.perf_counter()
            clock = await CoreProfileSessionTap.get_time_config(dvt)
            anchor = (before + time.perf_counter()) / 2
            ms_per_tick = float(clock["numer"]) / clock["denom"] / 1e6
            mon = await ctx.enter_async_context(await Sysmontap.create(dvt, 500))
            columns = [x.name for x in dataclasses.fields(mon.process_attributes_cls)]
            gpu = await ctx.enter_async_context(Graphics(dvt))
            tap = None
            cache = {}
            stream = None
            task = None
            base = 0
            if args.schedule or not args.counters_only:
                filters = TIMER_FILTERS | ({scheduling.MACH_SCHED} if args.schedule else set())
                tap = await ctx.enter_async_context(
                    CoreProfileSessionTap(
                        dvt,
                        clock,
                        filters,
                        sample_callstacks=False,
                        sample_interval=None if args.counters_only else args.sample_ms * 1_000_000,
                    )
                )
                shot = await tap.get_stackshot(timeout=12)
                task, base = get_task(shot, pid, cfg.get("uuid"))
                cache = (
                    task.get("shared_cache_dyld_load_info") or shot.get("shared_cache_dyld_load_info") or {}
                )
                data["osbuild"] = cfg["osbuild"]
                data["threadsAtStart"] = thread_snapshot(task)
                if not args.counters_only:
                    data["uuid"] = cfg["uuid"]
                    stream = tap.get_kdbuf_stream(raw)
            origin = time.perf_counter()
            start = clock["mach_absolute_time"] + round((origin - anchor) * 1000 / ms_per_tick)
            if args.schedule:
                threads = {r["tid"]: r["name"] for r in data["threadsAtStart"]}
                data["threadNames"] = {str(k): v for k, v in threads.items()}
                raw.scheduler = scheduling.Filter(
                    scheduling.Schedule(threads, start, ms_per_tick * 1000, args.seconds),
                    not args.counters_only,
                )
            data["recorded"] = datetime.now().astimezone().isoformat(timespec="seconds")
            print(f"录制 {data['app']}，PID {pid}，iOS {osversion}，{args.seconds} 秒。", flush=True)
            extra = {}
            if args.gauges:
                epoch_start = clock["usecs_since_epoch"] / 1e6 + (origin - anchor)
                extra.update(
                    network=metrics.network(dvt, data, epoch_start), energy=metrics.energy(dvt, data, origin)
                )
            if args.metal_hud:
                extra["hud"] = metrics.hud(udid, data, origin)
            for name in extra:
                data[name] = []

            async def sample_process():
                prev = None
                async for batch in mon:
                    if not isinstance(batch, dict) or "Processes" not in batch:
                        continue
                    t = (batch["EndMachAbsTime"] - start) * ms_per_tick
                    if t < 0 or t > args.seconds * 1000 or (prev is not None and t <= prev[0]):
                        continue
                    entry = batch["Processes"].get(pid)
                    if entry is None:
                        continue
                    row = dict(zip(columns, entry, strict=True))
                    if row.get("pid") != pid:
                        continue
                    values = metrics.cpu_row(row)
                    if values["cpu"] is not None:
                        data["cpu"].append(
                            {"ms": round(t, 3), **values, **metrics.rates(metrics.RATES, t, row, prev)}
                        )
                    prev = t, row

            async def sample_graphics():
                first = True
                async for sample in gpu:
                    if not isinstance(sample, dict):
                        continue
                    if first:
                        first = False
                        continue
                    t = (time.perf_counter() - origin) * 1e3
                    if 0 <= t <= args.seconds * 1000:
                        data["graphics"].append({"ms": round(t, 3), **metrics.gpu_row(sample)})

            jobs = [asyncio.create_task(sample_process()), asyncio.create_task(sample_graphics())]
            if tap:
                jobs.append(asyncio.create_task(tap.pump_kdbuf_chunks(raw)))
            optional_jobs = [
                asyncio.create_task(metrics.optional(data, key, coro)) for key, coro in extra.items()
            ]
            try:
                finished, _ = await asyncio.wait(
                    jobs, timeout=args.seconds + 0.35, return_when=asyncio.FIRST_COMPLETED
                )
                for job in finished:
                    job.result()
                if finished:
                    raise ValueError("设备提前结束了录制")
            finally:
                for job in jobs + optional_jobs:
                    job.cancel()
                await asyncio.gather(*jobs, *optional_jobs, return_exceptions=True)
        if await pc.process_identifier_for_bundle_identifier(bid) != pid:
            raise ValueError("录制时目标进程退出或重启，已丢弃采样")
    if not data["cpu"]:
        raise ValueError("本次没有目标 PID 的样本，请确认屏幕已解锁且应用在前台")
    if len(data["cpu"]) < args.seconds:
        data["warnings"].append("进程指标存在缺口。")
    if len(data["graphics"]) < max(1, args.seconds // 2):
        data["warnings"].append("设备图形指标存在缺口。")
    for section in extra:
        if not data[section]:
            msg = (
                "未收到目标进程的 Metal HUD 数据。需在冷启动时启用 HUD 日志。"
                if section == "hud"
                else f"{section} 未收到有效样本。"
            )
            data["warnings"].append(msg)
    if raw.scheduler:
        raw.scheduler.schedule.finish(data)
    if tap and task and not args.counters_only:
        print("设备录制已结束，正在本地匹配主程序调用栈。", flush=True)
        stacks, names = parse_samples(stream, clock, task, cache, cfg, pid, base, start, args.seconds)
        if not stacks:
            raise ValueError("没有采到目标进程的栈。检查前台状态，或使用 --counters-only。")
        data.setdefault("threadNames", {}).update(names)
        return data, stacks
    return data, []


def symbolize(cfg, exe, stacks):
    unique = sorted({key for _, _, path in stacks for key in path if key is not None})
    if not unique:
        return {}
    cmd = [str(exe), "--no-inlines", "--demangle", "--output-style=JSON"]
    request = "".join(f'CODE "{file.as_posix()}" {pc:#x}\n' for file, pc in unique)
    result = subprocess.run(
        cmd,
        input=request,
        text=True,
        encoding="utf8",
        errors="replace",
        capture_output=True,
        timeout=180,
        check=True,
    )
    mappings = sorted(cfg["source_map"].items(), key=lambda kv: len(kv[0]), reverse=True)
    out = {}
    for (file, pc), line in zip(unique, result.stdout.splitlines(), strict=True):
        response = json.loads(line)
        if int(response["Address"], 16) != pc or Path(response["ModuleName"]) != file:
            raise ValueError("符号输出与采样地址不一致")
        top = (response.get("Symbol") or [{}])[0]
        name = top.get("FunctionName", "")
        src = top.get("FileName", "").replace("\\", "/")
        for remote, local in mappings:
            remote = remote.replace("\\", "/").rstrip("/")
            if src.startswith(remote + "/"):
                src = local.as_posix() + src[len(remote) :]
                break
        if src.startswith("/"):
            src = Path(src).name
        resolved = bool(name and name != "??")
        client = file == cfg["dwarf"]
        if not resolved:
            name = cfg["executable"] + "+" + hex(pc - cfg["base"]) if client else "[" + file.name + "]"
        out[(file, pc)] = {
            "name": name,
            "module": file.name,
            "client": client,
            "resolved": resolved,
            "file": src,
            "line": int(top.get("Line") or 0),
        }
    return out


def prepare(data, stack_rows, symbols):
    frames = []
    numbers = {}
    samples = []
    for timestamp, tid, path in stack_rows:
        indices = []
        for value in path:
            frame = (
                symbols[value]
                if value is not None
                else {
                    "name": "[unmapped]",
                    "module": "Unknown",
                    "client": False,
                    "resolved": False,
                    "file": "",
                    "line": 0,
                }
            )
            key = (frame["name"], frame["file"], frame["line"], frame["module"])
            if key not in numbers:
                numbers[key] = len(frames)
                frames.append(frame)
            indices.append(numbers[key])
        samples.append([timestamp, tid, indices])
    data["frames"] = frames
    data["samples"] = samples
    client = [v for v in symbols.values() if v["client"]]
    data["symbols"] = {
        "unique": len(client),
        "resolved": sum(bool(r["resolved"]) for r in client),
        "otherResolved": sum(r["resolved"] and not r["client"] for r in symbols.values()),
        "lines": sum(bool(r["line"] and r["file"]) for r in client),
        "clientSamples": sum(any(frames[v]["client"] for v in stack) for _, _, stack in samples),
    }
    if samples and not data["symbols"]["resolved"]:
        raise ValueError("未解析出任何主程序函数，无法确认符号结果")
    return data


def run(args):
    cfg = target_config(args.config, stacks=not args.counters_only)
    symbolizer = args.symbolizer
    if not args.counters_only:
        if not symbolizer:
            symbolizer = (
                cfg["llvm_bin"] / "llvm-symbolizer.exe"
                if cfg.get("llvm_bin")
                else find_llvm_tool("llvm-symbolizer.exe")
            )
        if not symbolizer or not symbolizer.is_file():
            raise ValueError("找不到 llvm-symbolizer.exe，请设置 --symbolizer、llvm_bin 或 XCROSS_LLVM_BIN")

    async def at_most():
        return await asyncio.wait_for(record(cfg, args), timeout=args.seconds + 60)

    data, stack_rows = asyncio.run(at_most())
    symbols = symbolize(cfg, symbolizer, stack_rows)
    prepare(data, stack_rows, symbols)
    timeline.save(data, args.out)
    print(
        json.dumps(
            {
                **{k: len(data[k]) for k in ("cpu", "graphics", "network", "energy") if k in data},
                "hudFrames": sum(len(b["intervals"]) for b in data.get("hud", [])),
                "samples": len(data["samples"]),
                "scheduledRuns": len(data.get("schedule", [])),
                "symbols": data["symbols"],
                "warnings": data["warnings"],
            },
            ensure_ascii=False,
        )
    )
