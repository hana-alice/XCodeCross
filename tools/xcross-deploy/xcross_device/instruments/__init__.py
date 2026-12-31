"""Windows 直连已信任的 iPhone，录制开发应用性能或取回 Metal 跟踪。"""

import argparse
import asyncio
import json
import logging
import sys
from datetime import datetime
from pathlib import Path

from ..errors import XCrossDeviceError


def parser():
    ap = argparse.ArgumentParser(prog="xcross instruments", description=__doc__)
    commands = ap.add_subparsers(dest="command", required=True)
    target = argparse.ArgumentParser(add_help=False)
    target.add_argument(
        "--config", type=Path, required=True, help="xcross debug 的本地 JSON 配置，精确匹配已安装构建"
    )
    target.add_argument("--out", type=Path, help="新输出目录，默认写入当前目录的 xcross-runs")
    record = commands.add_parser("record", parents=[target], help="录制性能指标和 CPU 调用栈")
    record.add_argument("--seconds", type=int, default=12, choices=range(3, 61), metavar="3..60")
    record.add_argument(
        "--sample-ms", choices=[1, 2, 5, 10], default=5, type=int, help="CPU 栈采样间隔，单位毫秒"
    )
    record.add_argument("--counters-only", action="store_true", help="只采指标，无需二进制、符号或 LLVM")
    record.add_argument("--gauges", action="store_true", help="附加目标进程的网络流量计数与能耗评分")
    record.add_argument(
        "--schedule", action="store_true", help="录制开始时已存在的目标线程在各核的执行和就绪区间"
    )
    record.add_argument(
        "--metal-hud", action="store_true", help="仅提取目标 Metal HUD 的数值日志，冷启动时传入 HUD 开关"
    )
    record.add_argument("--foreground", action="store_true", help="请求已运行的应用回到前台，保留 PID")
    record.add_argument("--launch", action="store_true", help="仅在应用未运行时启动")
    record.add_argument("--symbolizer", type=Path, help="llvm-symbolizer 路径，默认查找 llvm_bin 和环境")
    vm = commands.add_parser("vm", parents=[target], help="单独采集 VM 区域分类，可能短暂停顿")
    commands.add_parser("leaks", parents=[target], help="手动扫描运行进程的堆，仅保存泄漏计数，可能暂停应用")
    alloc = commands.add_parser(
        "allocations", parents=[target], help="显式冷启动并汇总堆分配，已有进程时拒绝"
    )
    alloc.add_argument("--launch", required=True, action="store_true", help="允许带分配跟踪环境启动应用")
    alloc.add_argument("--seconds", metavar="1..30", type=int, choices=range(1, 31), default=5)
    vm.add_argument(
        "--interval",
        type=int,
        choices=range(1, 61),
        metavar="1..60",
        help="间隔指定秒数再取一次快照，比较同一进程",
    )
    metal = commands.add_parser(
        "metal", parents=[target], help="列出、取回 .gputrace，或显式请求 UE 冷启动抓帧"
    )
    metal.add_argument("action", choices=["list", "pull", "capture"])
    metal.add_argument("--name", help="pull 指定 list 中完整的文件名，不含目录")
    where = metal.add_mutually_exclusive_group()
    where.add_argument("--project", help="UE 项目名，默认使用可执行文件名")
    where.add_argument("--directory", help="目标 App 沙盒内的目录，例如 Documents/Captures")
    replay = commands.add_parser("export", help="离线重新生成旧版或当前版本的录制报告")
    replay.add_argument("capture", type=Path, help="已有的 capture.json")
    replay.add_argument("--out", type=Path, help="新输出目录")
    return ap


def main(argv):
    from . import heap, metal, record, timeline, vm

    cli = parser()
    args = cli.parse_args(argv)
    if args.command == "metal" and (
        (args.action == "pull") != bool(args.name) or (args.action == "list" and args.out)
    ):
        cli.error("仅 pull 需要 --name，list 无需 --out")
    if not args.out:
        args.out = Path.cwd() / "xcross-runs" / datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    if args.out.exists():
        cli.error("输出已存在，请指定新目录")
    level = logging.root.manager.disable
    try:
        # DVT diagnostics may contain information outside the selected application.
        logging.disable(logging.ERROR)
        if args.command == "export":
            data = json.loads(args.capture.read_text(encoding="utf-8-sig"))
            if data.get("samples") and not data.get("stackFormat"):
                warning = "早期录制可能把返回地址计作栈根。请重新录制以验证调用关系。"
                if warning not in data.setdefault("warnings", []):
                    data["warnings"].append(warning)
                print(warning, file=sys.stderr)
            timeline.save(data, args.out)
        elif args.command == "metal":
            asyncio.run(metal.main(args))
            return 0
        elif args.command == "vm":
            asyncio.run(asyncio.wait_for(vm.run(args), timeout=90 + (args.interval or 0)))
        elif args.command in ("leaks", "allocations"):
            asyncio.run(asyncio.wait_for(heap.run(args), timeout=120))
        else:
            record.run(args)
        print("已保存", args.out)
        return 0
    except KeyboardInterrupt:
        return 130
    except XCrossDeviceError as exc:
        print(exc.message, file=sys.stderr)
        return exc.code
    except ImportError as exc:
        print(f"缺少 {exc.name}，请检查 xcross-deploy 的 pymobiledevice3 11.84.0 环境。", file=sys.stderr)
        return 1
    except Exception as exc:
        msg = (
            str(exc)
            if isinstance(exc, (ValueError, FileNotFoundError))
            else "检查输入文件、设备连接、开发者模式和目标应用状态。"
        )
        print(f"{type(exc).__name__} {msg}", file=sys.stderr)
        return 1
    finally:
        logging.disable(level)
