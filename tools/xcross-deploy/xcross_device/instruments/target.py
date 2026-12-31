"""App and PID checks shared by the recording and snapshot commands."""

from contextlib import asynccontextmanager
from pathlib import Path

from ..debug_config import load_config, parser
from ..debug_package import validate_symbols
from ..lldb_bridge import select_usb
from ..session import lockdown_context


def target_config(path, *, stacks):
    cfg = load_config(parser().parse_args(["offline", "--config", str(path.resolve())]))
    for field in ("installed_bundle_id", "executable", "build_number"):
        if not cfg.get(field):
            raise ValueError(f"配置缺少 {field}")
    if stacks:
        if not cfg.get("binary") or not cfg.get("dsym"):
            raise ValueError("录制调用栈需要 binary 和 dsym，或使用 --counters-only")
        meta = validate_symbols(cfg["binary"], cfg["dsym"])
        cfg["uuid"] = meta["uuid"].upper()
        cfg["dwarf"] = Path(meta["dwarf"])
        _, cfg["base"], cfg["span"] = image(cfg["binary"])
    return cfg


async def device(cfg):
    from pymobiledevice3.services.installation_proxy import InstallationProxyService

    u = await select_usb(cfg.get("udid"))
    async with lockdown_context(u, autopair=False) as lc:
        if not await lc.get_developer_mode_status():
            raise ValueError("设备未启用开发者模式")
        osversion = str(lc.product_version)
        cfg["osbuild"] = str(await lc.get_value(key="BuildVersion"))
        if int(osversion.split(".")[0]) < 17:
            raise ValueError("性能采集需要 iOS 17 及以上的设备通道")
        async with InstallationProxyService(lc) as svc:
            bid = cfg["installed_bundle_id"]
            app = (await svc.get_apps(application_type="User", bundle_identifiers=[bid])).get(bid) or {}
            if (
                app.get("IsPlaceholder")
                or app.get("CFBundleExecutable") != cfg["executable"]
                or str(app.get("CFBundleVersion")) != cfg["build_number"]
            ):
                raise ValueError("设备上的应用、构建号或可执行文件不匹配")
            metal = app.get("MetalCaptureEnabled")
    return u, osversion, metal


async def running(pc, bid, args):
    pid = await pc.process_identifier_for_bundle_identifier(bid)
    if not pid or pid <= 0:
        if not getattr(args, "launch", False):
            raise ValueError("请先打开目标应用，record 也支持 --launch")
        env = {"MTL_HUD_ENABLED": "1", "MTL_HUD_LOG_ENABLED": "1"} if args.metal_hud else {}
        pid = await pc.launch(
            bundle_id=bid, arguments=[], kill_existing=False, start_suspended=False, environment=env
        )
    elif getattr(args, "foreground", False):
        active = await pc.launch(bundle_id=bid, arguments=[], kill_existing=False, start_suspended=False)
        if pid != active:
            raise ValueError("切换前台后 PID 改变，已停止")
    if not pid or pid <= 0 or await pc.process_identifier_for_bundle_identifier(bid) != pid:
        raise ValueError("目标 PID 不稳定")
    return int(pid)


@asynccontextmanager
async def instruments(udid):
    from pymobiledevice3.remote.rsd_tunnel import PreferredRsdTunnel
    from pymobiledevice3.services.dvt.instruments.dvt_provider import DvtProvider
    from pymobiledevice3.services.dvt.instruments.process_control import ProcessControl

    async with (
        PreferredRsdTunnel(serial=udid, autopair=False) as rsd,
        DvtProvider(rsd) as dvt,
        ProcessControl(dvt) as pc,
    ):
        yield dvt, pc


def image(path):
    from apple_symbols.macho import parse_macho

    with path.open("rb") as src:
        obj = parse_macho(src)
    if not obj or not obj.uuid or not obj.vmsize or obj.vmaddr is None:
        raise ValueError(f"无法读取 Mach-O 代码段 {path.name}")
    return str(obj.uuid).upper(), obj.vmaddr, obj.vmsize
