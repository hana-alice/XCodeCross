"""Offline exports from one filtered iPhone recording. All time inputs are milliseconds."""

from collections import Counter, defaultdict
import csv
import json
from pathlib import Path

from . import wpa

SCHEMA = "https://www.speedscope.app/file-format-schema.json"
CHANNELS = {
    "cpu": {
        "cpu": "App CPU (%)",
        "footprint": "Physical footprint (MiB)",
        "resident": "Resident memory (MiB)",
        "threads": "Threads",
        "running": "Runnable threads (numRunning)",
        "userCPU": "User CPU (%)",
        "systemCPU": "System CPU (%)",
        "anonymous": "Anonymous memory (MiB)",
        "compressed": "Compressed memory (MiB)",
        "purgeable": "Purgeable memory (MiB)",
        "virtual": "Virtual size (MiB)",
        "readKiBs": "Disk read (KiB/s)",
        "writeKiBs": "Disk write (KiB/s)",
        "contextSwitches": "Context switches/s",
        "faults": "Page faults/s",
        "pageIns": "Page ins/s",
        "wakeups": "Interrupt wakeups/s",
        "idleWakeups": "Idle wakeups/s",
    },
    "network": {
        "rxKiBs": "Network receive (KiB/s)",
        "txKiBs": "Network send (KiB/s)",
        "rxPackets": "Received packets/s",
        "txPackets": "Sent packets/s",
    },
    "energy": {
        "energy": "Energy cost",
        "energyCPU": "CPU cost",
        "energyGPU": "GPU cost",
        "energyDisplay": "Display cost",
        "energyNetwork": "Network cost",
    },
    "graphics": {
        "fps": "Display CA FPS",
        "gpu": "Device GPU (%)",
        "renderer": "Device renderer (%)",
        "tiler": "Device tiler (%)",
    },
}


def encode(data):
    return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def label(data, tid):
    name = data.get("threadNames", {}).get(str(tid)) or "Thread"
    return f"{name} · {tid}"


def speedscope(data):
    shared = []
    for f in data["frames"]:
        item = {"name": f["name"] if f["client"] or not f["resolved"] else f["module"] + " · " + f["name"]}
        if f["file"] and f["line"] > 0:
            item.update(file=f["file"], line=f["line"])
        shared.append(item)
    threads = defaultdict(list)
    for _, tid, stack in data["samples"]:
        threads[tid].append(stack)
    profiles = []
    for tid, stacks in sorted(threads.items(), key=lambda item: -len(item[1])):
        profiles.append(
            dict(
                type="sampled",
                name=label(data, tid),
                unit="milliseconds",
                startValue=0,
                endValue=len(stacks) * data["interval"],
                samples=stacks,
                weights=[data["interval"]] * len(stacks),
            )
        )
    return {
        "$schema": SCHEMA,
        "name": data["app"] + " · sampled CPU",
        "activeProfileIndex": 0,
        "shared": {"frames": shared},
        "profiles": profiles,
    }


def trace_events(data):
    pid = data["pid"]
    events = []
    for process, name in [(pid, data["app"]), (0, "iPhone · device-wide")]:
        events.append(dict(ph="M", name="process_name", pid=process, tid=0, ts=0, args={"name": name}))
    for tid in data.get("threadNames", {}):
        events.append(
            dict(ph="M", name="thread_name", pid=pid, tid=int(tid), ts=0, args={"name": label(data, tid)})
        )
    for at, duration, tid, core, ready in data.get("schedule", []):
        if ready:
            events.append(
                dict(ph="X", pid=pid, tid=tid, ts=at - ready, dur=ready, name="Ready", cat="Runnable")
            )
        events.append(
            dict(ph="X", pid=pid, tid=tid, ts=at, dur=duration, name=f"CPU {core}", cat="Scheduled")
        )
    for section, metrics in CHANNELS.items():
        for row in data.get(section, []):
            for key, name in metrics.items():
                if row.get(key) is not None:
                    events.append(
                        dict(
                            ph="C",
                            pid=0 if section == "graphics" else pid,
                            tid=0,
                            cat=section,
                            name=name,
                            ts=round(row["ms"] * 1000),
                            args={"value": row[key]},
                        )
                    )
    # A sample describes one instant, not the interval from it to the next sample.
    frames = data["frames"]
    for ms, tid, stack in data["samples"]:
        leaf = frames[stack[-1]]
        closest = next((frames[n] for n in reversed(stack) if frames[n]["client"]), None)
        args = {"module": leaf["module"], "frames": " > ".join(frames[n]["name"] for n in stack)}
        if closest:
            args["App function"] = closest["name"]
            if closest["file"] and closest["line"]:
                args["source"] = closest["file"] + ":" + str(closest["line"])
        events.append(
            dict(
                ph="i",
                s="t",
                ts=round(ms * 1000),
                pid=pid,
                tid=tid,
                name=leaf["name"],
                cat="CPU sample",
                args=args,
            )
        )
    events.sort(key=lambda e: e["ts"])
    return {"traceEvents": events, "displayTimeUnit": "ms"}


def folded(data):
    counts = Counter()
    for _, tid, stack in data["samples"]:
        parts = [label(data, tid), *(data["frames"][n]["name"] for n in stack)]
        line = ";".join(s.replace(";", "；").replace("\r", " ").replace("\n", " ") for s in parts)
        counts[line] += 1
    return "".join(f"{key} {n}\n" for key, n in counts.most_common())


def write_csv(data, output):
    with (output / "counters.csv").open("x", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        keys = [col for channels in CHANNELS.values() for col in channels]
        writer.writerow(
            ["ms", "scope", "source", *(name for metrics in CHANNELS.values() for name in metrics.values())]
        )
        rows = [(r["ms"], sec, r) for sec in CHANNELS for r in data.get(sec, [])]
        for t, sec, row in sorted(rows, key=lambda r: r[0]):
            writer.writerow(
                [t, "device" if sec == "graphics" else "process", sec, *(row.get(k) for k in keys)]
            )
    if data.get("hud"):
        with (output / "hud-frames.csv").open("x", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(
                ["frame", "present_ms", "gpu_ms", "batch_received_ms", "graphics_MB", "process_MB"]
            )
            for b in data["hud"]:
                for index, (dt, gpu) in enumerate(zip(b["intervals"], b["gpuTimes"], strict=True)):
                    writer.writerow(
                        [b["first"] + index, dt, gpu, b["receivedMs"], b["graphicsMB"], b["processMB"]]
                    )
    if data.get("schedule"):
        with (output / "schedule.csv").open("x", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["start_us", "on_cpu_us", "tid", "cpu", "ready_before_us"])
            writer.writerows(data["schedule"])


def html(data):
    payload = encode(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return Path(__file__).with_name("report.html.in").read_text(encoding="utf8").replace("__DATA__", payload)


def save(data, output):
    output.mkdir(parents=True, exist_ok=False)
    (output / "capture.json").write_text(encode(data), encoding="utf8")
    write_csv(data, output)
    (output / "perfetto.json").write_text(encode(trace_events(data)), encoding="utf8")
    if data["samples"]:
        wpa.write(data, output)
        (output / "cpu.speedscope.json").write_text(encode(speedscope(data)), encoding="utf8")
        (output / "cpu.folded").write_text(folded(data), encoding="utf8")
    (output / "report.html").write_text(html(data), encoding="utf8")
