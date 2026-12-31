"""Offline unit and contract tests for native Metal GPU frame capture (gputools) and .gputrace inspection."""

from __future__ import annotations

import asyncio
import csv
import json
from pathlib import Path
import plistlib
import struct
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/xcross-deploy"))

from xcross_device.instruments import _validate_args, gputools_xpc, gputrace, metal, parser


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + b"\x00" * (4 - rem)


def _pack_mtsp_record(
    fn_id: int,
    sig: str,
    arg_bytes: bytes,
    *,
    flags: int = 0,
    ret_sig: str | None = None,
    ret_bytes: bytes = b"",
    bt_frames: list[int] | None = None,
) -> bytes:
    body = bytearray()
    body += _pad4(sig.encode("ascii") + b"\x00")
    body += _pad4(arg_bytes)
    if ret_sig is not None:
        flags |= 1
        body += _pad4(ret_sig.encode("ascii") + b"\x00")
        body += _pad4(ret_bytes)
    if bt_frames:
        flags |= 8
        body += struct.pack("<II", len(bt_frames), 8)
        for pc in bt_frames:
            body += struct.pack("<Q", pc)
    rec_len = 36 + len(body)
    hdr = struct.pack("<Ii6II", rec_len, fn_id, 0, 0, 0, 0, 0, 0, flags)
    return hdr + bytes(body)


def _build_synthetic_gputrace(root: Path, *, include_xss_label: bool = False) -> None:
    """Create a complete, valid synthetic `.gputrace` directory for offline parser & report tests."""
    root.mkdir(parents=True, exist_ok=True)

    # 1. metadata plist
    (root / "metadata").write_bytes(
        plistlib.dumps(
            {
                "DYCaptureSession.graphics_api": 2,
                "DYCaptureEngine.captured_frames_count": 1,
                "nativePointerSize": 8,
            },
            fmt=plistlib.FMT_BINARY,
        )
    )

    # 2. Build store0 + index (xdic)
    dev_info = gputools_xpc.encode_nskeyedarchive(
        lambda add_obj, add_class, enc: add_obj(
            {
                "$class": add_class("DYGTDeviceInfo", ("NSObject",)),
                "name": enc("SyntheticPhone"),
                "productType": enc("iPhone17,4"),
                "version": enc("26.0.1"),
                "build": enc("23A355"),
                "metalVersion": enc("370.63"),
            }
        )
    )
    dev_prof = gputools_xpc.encode_nskeyedarchive(
        lambda add_obj, add_class, enc: add_obj(
            {
                "$class": add_class("NSArray", ("NSObject",)),
                "NS.objects": [
                    add_obj(
                        {
                            "$class": add_class("DYGTMTLDeviceProfile", ("NSObject",)),
                            "name": enc("Apple A18 GPU"),
                            "supportedGPUFamilies": enc([1001, 1009]),
                        }
                    )
                ],
            }
        )
    )
    tex_desc = struct.pack("<12Q", 115, 2, 92, 1280, 720, 1, 1, 1, 1, 0, 0, 5) + b"\x00" * 48
    pso_desc = struct.pack("<3Q", 115, 0x2001, 0x2002) + b"\x00" * 64
    tile_desc = struct.pack("<4Q", 115, 0, 0, 0x2003) + b"\x00" * 32
    rpd_desc = struct.pack("<4Q", 115, 0x3001, 0, 0x1001) + b"\x00" * 64

    store_items = [
        ("(device info)", dev_info),
        ("(device profile)", dev_prof),
        ("TEX_DESC_1", tex_desc),
        ("PSO_DESC_1", pso_desc),
        ("TILE_DESC_1", tile_desc),
        ("RPD_DESC_1", rpd_desc),
    ]
    store_blob = bytearray()
    entry_rows = []
    name_lens = []
    str_table = bytearray()
    for name, raw in store_items:
        comp = zlib.compress(raw)
        off = len(store_blob)
        store_blob += comp
        entry_rows.append((len(raw), len(comp), off, 1, 0))
        nb = name.encode("utf-8") + b"\x00"
        name_lens.append(len(nb))
        str_table += nb
    nbuckets = 16
    index_blob = bytearray(struct.pack("<4sIIII", b"xdic", 0, nbuckets, len(store_items), len(store_items)))
    index_blob += b"\xff" * (nbuckets * 12)
    for uncomp, comp_sz, off, fl, sidx in entry_rows:
        index_blob += struct.pack("<IIQII", uncomp, comp_sz, off, fl, sidx)
    for nl in name_lens:
        index_blob += struct.pack("<H", nl)
    index_blob += str_table
    (root / "index").write_bytes(bytes(index_blob))
    (root / "store0").write_bytes(bytes(store_blob))

    # 3. Synthetic MTLB shader library with vertex, fragment, compute functions
    def mtlb_entry(name: str, stype: int, digest: bytes) -> bytes:
        nb = name.encode("utf-8") + b"\x00"
        inner = (
            b"NAME" + struct.pack("<H", len(nb)) + nb
            + b"TYPE" + struct.pack("<H", 1) + bytes([stype])
            + b"HASH" + struct.pack("<H", len(digest)) + digest
            + b"ENDT"
        )
        return struct.pack("<I", 4 + len(inner)) + inner

    fl_blob = (
        mtlb_entry("Main_VS", 0, b"\xaa" * 32)
        + mtlb_entry("Main_FS", 1, b"\xbb" * 32)
        + mtlb_entry("Tile_Resolve", 2, b"\xcc" * 32)
        + mtlb_entry("Unused_CS", 2, b"\xdd" * 32)
    )
    fl_off = 96
    mtlb_hdr = struct.pack(
        "<4sHHBBBBHHQQQQQQQQQ",
        b"MTLB", 1, 2, 0, 2, 0, 0, 0, 0,
        fl_off + len(fl_blob), fl_off, len(fl_blob),
        0, 0, 0, 0, 0, 0,
    )
    mtlb_hdr = mtlb_hdr.ljust(fl_off, b"\x00")
    (root / "SHADER_LIB_1").write_bytes(mtlb_hdr + fl_blob)

    # 4. Synthetic CAMetalLayer erutpac BGRA8Unorm 4x2 opaque swapchain image (alpha=0)
    w, h, bpr = 4, 2, 16
    px = bytearray()
    for y in range(h):
        for x in range(w):
            # B, G, R, A=0 (testing opaque swapchain detection!)
            px += bytes([10 + x * 40, 120, 200 + y * 20, 0])
    erutpac_hdr = b"erutpac\x00" + struct.pack("<II8Q", 0x10002, 256, 1, 80, w, h, 1, bpr, len(px), 0)
    erutpac_hdr = erutpac_hdr.ljust(256, b"\x00")
    (root / "CAMetalLayer-1-index-10").write_bytes(erutpac_hdr + bytes(px))

    # 5. Synthetic buffer blob on disk
    (root / "MTLBuffer-1-0").write_bytes(b"\x01" * 4096)

    # 6. device-resources-* MTSP stream
    dev_h = 0x9000
    lib_h = 0x8000
    dev_recs = [
        _pack_mtsp_record(-16290, "CS", struct.pack("<Q", lib_h) + _pad4(b"Main_VS\x00"), ret_sig="t", ret_bytes=struct.pack("<Q", 0x2001)),
        _pack_mtsp_record(-16290, "CS", struct.pack("<Q", lib_h) + _pad4(b"Main_FS\x00"), ret_sig="t", ret_bytes=struct.pack("<Q", 0x2002)),
        _pack_mtsp_record(-16290, "CS", struct.pack("<Q", lib_h) + _pad4(b"Tile_Resolve\x00"), ret_sig="t", ret_bytes=struct.pack("<Q", 0x2003)),
        _pack_mtsp_record(-16310, "CU", struct.pack("<Q", dev_h) + _pad4(b"TEX_DESC_1\x00"), ret_sig="t", ret_bytes=struct.pack("<Q", 0x1001)),
        _pack_mtsp_record(-16240, "CS", struct.pack("<Q", 0x1001) + _pad4(b"SceneColor\x00")),
        _pack_mtsp_record(-16313, "CU<b>ulul", struct.pack("<Q", dev_h) + _pad4(b"MTLBuffer-1-0\x00") + struct.pack("<QQ", 4096, 0), ret_sig="t", ret_bytes=struct.pack("<Q", 0x3001)),
        _pack_mtsp_record(-16372, "CS", struct.pack("<Q", 0x3001) + _pad4(b"VertexBuffer\x00")),
        _pack_mtsp_record(-16302, "CUultt", struct.pack("<Q", dev_h) + _pad4(b"PSO_DESC_1\x00") + struct.pack("<QQQ", 3, 0, 0), ret_sig="t", ret_bytes=struct.pack("<Q", 0x4001)),
        _pack_mtsp_record(-16090, "CUultt", struct.pack("<Q", dev_h) + _pad4(b"TILE_DESC_1\x00") + struct.pack("<QQQ", 0, 0, 0), ret_sig="t", ret_bytes=struct.pack("<Q", 0x4002)),
        _pack_mtsp_record(-16309, "CU", struct.pack("<Q", dev_h) + _pad4(b"SAMP\x00"), ret_sig="t", ret_bytes=struct.pack("<Q", 0x5001)),
        _pack_mtsp_record(-16311, "CU", struct.pack("<Q", dev_h) + _pad4(b"DSS\x00"), ret_sig="t", ret_bytes=struct.pack("<Q", 0x6001)),
    ]
    (root / "device-resources-0x9000").write_bytes(b"MTSP" + struct.pack("<I", 0x400) + b"".join(dev_recs))

    # 7. capture MTSP stream
    q_h, cb_h, enc_h = 0x7000, 0x7001, 0x7002
    pass_label = "Pass</script><img src=x>" if include_xss_label else "MainScenePass"
    cap_recs = [
        _pack_mtsp_record(-15701, "CU", struct.pack("<Q", q_h) + _pad4(b"CB_DESC\x00"), ret_sig="t", ret_bytes=struct.pack("<Q", cb_h)),
        _pack_mtsp_record(-16365, "CS", struct.pack("<Q", cb_h) + _pad4(b"FrameCB\x00")),
        _pack_mtsp_record(-16353, "CU", struct.pack("<Q", cb_h) + _pad4(b"RPD_DESC_1\x00"), ret_sig="t", ret_bytes=struct.pack("<Q", enc_h)),
        _pack_mtsp_record(-16281, "CS", struct.pack("<Q", enc_h) + _pad4(pass_label.encode("utf-8") + b"\x00")),
        _pack_mtsp_record(-16244, "CS", struct.pack("<Q", enc_h) + _pad4(b"Frame 1\x00")),
        _pack_mtsp_record(-16244, "CS", struct.pack("<Q", enc_h) + _pad4(b"BasePass\x00")),
        _pack_mtsp_record(-16270, "C@6d", struct.pack("<Q6d", enc_h, 0.0, 0.0, 1280.0, 720.0, 0.0, 1.0)),
        _pack_mtsp_record(-16279, "Ct", struct.pack("<QQ", enc_h, 0x4001)),
        _pack_mtsp_record(-16261, "Ctul", struct.pack("<QQQ", enc_h, 0x1001, 0)),
        _pack_mtsp_record(-16278, "Ctulul", struct.pack("<QQQQ", enc_h, 0x3001, 0, 0)),
        _pack_mtsp_record(-16249, "Cululultulul", struct.pack("<QQQQQQQ", enc_h, 3, 300, 0, 0x3001, 0, 2), bt_frames=[0x1000, 0x2000, 0x3000]),
        _pack_mtsp_record(-16279, "Ct", struct.pack("<QQ", enc_h, 0x4002)),
        _pack_mtsp_record(-16137, "C@3ul", struct.pack("<Q3Q", enc_h, 16, 16, 1), bt_frames=[0x1000, 0x2000]),
        _pack_mtsp_record(-16243, "C", struct.pack("<Q", enc_h)),
        _pack_mtsp_record(-16243, "C", struct.pack("<Q", enc_h)),
        _pack_mtsp_record(-16280, "C", struct.pack("<Q", enc_h)),
        _pack_mtsp_record(-16359, "Ct", struct.pack("<QQ", cb_h, 0x9999)),
        _pack_mtsp_record(-16363, "C", struct.pack("<Q", cb_h)),
    ]
    (root / "capture").write_bytes(b"MTSP" + struct.pack("<I", 0x400) + b"".join(cap_recs))


class TestGPUToolsCodecAndTransfer(unittest.IsolatedAsyncioTestCase):
    def test_nskeyedarchive_roundtrip_gt_types(self):
        desc_blob = gputools_xpc.encode_gt_capture_descriptor(
            7, frames=2, stream_ref=0x12345, ignore_unused_resources=True, include_backtrace=False
        )
        decoded = gputools_xpc.decode_nskeyedarchive(desc_blob)
        self.assertEqual(decoded["_class"], "GTCaptureDescriptor")
        self.assertEqual(decoded["requestID"], 7)
        self.assertEqual(decoded["triggerHitsToEnd"], 2)
        self.assertEqual(decoded["streamRef"], 0x12345)
        self.assertTrue(decoded["ignoreUnusedResources"])
        self.assertFalse(decoded["includeBacktrace"])
        self.assertTrue(decoded["isToolsCapture"])

        q_blob = gputools_xpc.encode_gt_query_capturables(42)
        q_dec = gputools_xpc.decode_nskeyedarchive(q_blob)
        self.assertEqual(q_dec["_class"], "GTCaptureQueryCapturables")
        self.assertEqual(q_dec["requestID"], 42)

        url_blob = gputools_xpc.encode_nsurl("gtsandboxid://demo/frame.gputrace?id=2")
        url_dec = gputools_xpc.decode_nskeyedarchive(url_blob)
        self.assertEqual(url_dec["_class"], "NSURL")
        self.assertEqual(url_dec["relative"], "gtsandboxid://demo/frame.gputrace?id=2")

        host_svcs = gputools_xpc.decode_nskeyedarchive(gputools_xpc.encode_host_services("HOST-TEST-UDID"))
        protos = {s["serviceProperties"]["protocolName"] for s in host_svcs}
        self.assertIn("GTFileWriterService", protos)
        self.assertIn("GTURLAccessProvider", protos)

    def test_stream_ref_selection_and_query_reply_unwrapping(self):
        objs = {
            "devices": [{"name": "Apple GPU", "streamRef": 10}],
            "commandQueues": [{"label": "MainQ", "streamRef": 20}],
            "metalLayers": [{"label": "Swapchain", "streamRef": 30}],
            "captureScopes": [{"label": "FrameScope", "streamRef": 40}],
        }
        self.assertEqual(gputools_xpc.select_stream_ref(objs, boundary="auto"), (30, "metalLayer"))
        self.assertEqual(gputools_xpc.select_stream_ref(objs, boundary="frame"), (30, "metalLayer"))
        self.assertEqual(gputools_xpc.select_stream_ref(objs, boundary="command-buffer"), (20, "commandQueue"))
        self.assertEqual(gputools_xpc.select_stream_ref(objs, boundary="scope"), (40, "captureScope"))
        self.assertEqual(gputools_xpc.select_stream_ref(objs, explicit_stream_ref=99), (99, "explicit"))

        # Real iOS devices often expose CAMetalLayer with layerAddress/deviceStreamRef and no streamRef;
        # auto/frame must choose full-frame boundary (streamRef=0), NOT fall back to single-CB commandQueue!
        ios_objs = {
            "devices": [{"name": "Apple A18 GPU", "streamRef": 1}],
            "commandQueues": [{"streamRef": 4, "queueAddress": 0x1000}],
            "metalLayers": [{"deviceStreamRef": 1, "layerAddress": 0x2000}],
            "captureScopes": [{"label": "1 Frame", "deviceStreamRef": 1, "scopeAddress": 0x3000}],
        }
        self.assertEqual(gputools_xpc.select_stream_ref(ios_objs, boundary="auto"), (0, "metalLayer"))
        self.assertEqual(gputools_xpc.select_stream_ref(ios_objs, boundary="frame"), (0, "metalLayer"))
        self.assertEqual(gputools_xpc.select_stream_ref(ios_objs, boundary="command-buffer"), (4, "commandQueue"))

        # Verify NSArray<GTCaptureResponse> unwrapping
        inner_data = gputools_xpc.encode_nskeyedarchive(lambda a, c, enc: enc(objs))
        wrapped = gputools_xpc.encode_nskeyedarchive(
            lambda a, c, enc: enc([{"data": inner_data}])
        )
        extracted = gputools_xpc._extract_capture_objects_from_query_reply({"response": wrapped})
        self.assertEqual(extracted["metalLayers"][0]["streamRef"], 30)

    def test_file_writer_session_reassembly_and_path_safety(self):
        # Reject traversal, reserved names, absolute paths, and case-insensitive collisions
        for bad_entries in (
            [],
            [{"path": "../escape", "fileSize": 1}],
            [{"path": "/abs/file", "fileSize": 1}],
            [{"path": "sub/CON.txt", "fileSize": 1}],
            [{"path": "a", "fileSize": 1}, {"path": "A", "fileSize": 1}],
            [{"path": "dir", "fileSize": 1}, {"path": "dir/file", "fileSize": 1}],
            [{"path": "bad", "fileSize": -5}],
        ):
            with self.assertRaises(ValueError, msg=f"expected rejection for {bad_entries}"):
                gputools_xpc.validate_file_entries(bad_entries)

        # Valid multi-file chunked transfer (including empty file & nested subdir)
        entries = [
            {"path": "metadata", "fileSize": 5},
            {"path": "empty", "fileSize": 0},
            {"path": "sub/capture", "fileSize": 6},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "sample.gputrace"
            sess = gputools_xpc.FileWriterSession(entries, dest, compression=0)
            # Split arbitrarily across file boundaries
            sess.write(b"hel")
            sess.write(b"loMTSP")
            sess.write(b"99")
            res = sess.finalize()
            self.assertEqual(res["bytes"], 11)
            self.assertEqual(res["files"], 3)
            self.assertEqual((dest / "metadata").read_bytes(), b"hello")
            self.assertEqual((dest / "empty").read_bytes(), b"")
            self.assertEqual((dest / "sub" / "capture").read_bytes(), b"MTSP99")
            self.assertFalse(dest.with_name(dest.name + ".partial").exists())

            # Incomplete transfer refuses to publish final bundle
            dest2 = Path(tmp) / "incomplete.gputrace"
            sess2 = gputools_xpc.FileWriterSession([{"path": "a", "fileSize": 10}], dest2, compression=0)
            sess2.write(b"1234")
            with self.assertRaises(ValueError):
                sess2.finalize()
            self.assertFalse(dest2.exists())

    async def test_client_empty_dict_reply_resolves_future(self):
        from pymobiledevice3.remote.xpc_message import XpcFlags

        client = gputools_xpc.GPUToolsClient(xpc=None)
        fut = asyncio.get_running_loop().create_future()
        client.pending[17] = fut

        class DummyWrapper:
            flags = XpcFlags.REPLY | XpcFlags.DATA_PRESENT
            message_id = 17

        client._dispatch_message(DummyWrapper(), {})
        self.assertTrue(fut.done())
        self.assertEqual(fut.result(), {})


class TestGputraceOfflineParser(unittest.TestCase):
    def test_parse_and_export_synthetic_gputrace(self):
        with tempfile.TemporaryDirectory() as tmp:
            trace_dir = Path(tmp) / "demo.gputrace"
            out_dir = Path(tmp) / "report"
            _build_synthetic_gputrace(trace_dir, include_xss_label=True)

            res = gputrace.export_gputrace_report(trace_dir, out_dir)
            frame = res["frame"]
            self.assertEqual(res["device"]["gpuName"], "Apple A18 GPU")
            self.assertEqual(res["device"]["iosVersion"], "26.0.1")
            self.assertEqual(frame["commandBufferCount"], 1)
            self.assertEqual(frame["passCount"], 1)
            self.assertEqual(frame["drawCallCount"], 1)
            self.assertEqual(frame["dispatchCount"], 1)
            self.assertEqual(frame["triangleCount"], 200)  # 300 indices / 3 * 2 instances
            self.assertEqual(frame["textureCount"], 1)
            self.assertEqual(frame["bufferCount"], 1)
            self.assertEqual(frame["pipelineCount"], 2)
            self.assertEqual(frame["shaderFunctionCount"], 4)
            self.assertEqual(frame["usedShaderCount"], 3)

            # Verify preview PNG exported with valid PNG signature and opaque RGB color type (2)
            self.assertEqual(len(res["previews"]), 1)
            png_path = out_dir / res["previews"][0]["file"]
            png_bytes = png_path.read_bytes()
            self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
            w, h, depth, ctype = struct.unpack_from(">IIBB", png_bytes, 16)
            self.assertEqual((w, h, depth, ctype), (4, 2, 8, 2))

            # Verify CSV outputs
            with (out_dir / "draws.csv").open(encoding="utf-8-sig") as fh:
                draw_rows = list(csv.DictReader(fh))
            self.assertEqual(len(draw_rows), 2)
            self.assertEqual(draw_rows[0]["vertexShader"], "Main_VS")
            self.assertEqual(draw_rows[0]["fragmentShader"], "Main_FS")
            self.assertEqual(draw_rows[0]["debugGroup"], "Frame 1 / BasePass")
            self.assertEqual(draw_rows[0]["triangles"], "200")
            self.assertEqual(draw_rows[0]["backtraceDepth"], "3")
            self.assertEqual(draw_rows[1]["call"], "dispatchThreadsPerTile")
            self.assertEqual(draw_rows[1]["tileOrComputeShader"], "Tile_Resolve")

            with (out_dir / "shaders.csv").open(encoding="utf-8-sig") as fh:
                sh_rows = {r["name"]: r for r in csv.DictReader(fh)}
            self.assertEqual(sh_rows["Main_VS"]["usedInFrame"], "true")
            self.assertEqual(sh_rows["Unused_CS"]["usedInFrame"], "false")

            # Verify HTML report escapes malicious pass label cleanly
            html_text = (out_dir / "gputrace-report.html").read_text(encoding="utf-8")
            self.assertNotIn("Pass</script><img src=x>", html_text)
            self.assertIn("Pass&lt;/script&gt;&lt;img src=x&gt;", html_text)
            self.assertIn("data:image/png;base64,", html_text)


class TestMetalCliContracts(unittest.IsolatedAsyncioTestCase):
    def test_cli_validation_and_backwards_compatibility(self):
        cli = parser()

        # Legacy UE capture auto-routing preserved for plain `--config`
        legacy_args = cli.parse_args(["metal", "capture", "--config", "example.json"])
        _validate_args(cli, legacy_args)
        self.assertEqual(metal.resolve_capture_method(legacy_args), "ue")

        # Native gputools routing for `--bundle-id`, `--pid`, `--launch`, `--wireless`, or `--method gputools`
        for argv in (
            ["metal", "capture", "--bundle-id", "com.example.app"],
            ["metal", "capture", "--bundle-id", "com.example.app", "--launch", "--wireless", "--frames", "2", "--inspect"],
            ["metal", "capture", "--config", "example.json", "--launch"],
            ["metal", "capture", "--config", "example.json", "--method", "gputools"],
            ["metal", "capture", "--pid", "4321", "--stream-ref", "0x104c51000"],
        ):
            parsed = cli.parse_args(argv)
            _validate_args(cli, parsed)
            self.assertEqual(metal.resolve_capture_method(parsed), "gputools", msg=f"argv={argv}")

        # Probe works with zero targets and supports --wireless
        probe_args = cli.parse_args(["metal", "probe", "--wireless", "--json"])
        _validate_args(cli, probe_args)

        # Inspect works 100% offline via positional or --trace
        insp1 = cli.parse_args(["metal", "inspect", "demo.gputrace"])
        _validate_args(cli, insp1)
        insp2 = cli.parse_args(["metal", "inspect", "--trace", "demo.gputrace", "--json"])
        _validate_args(cli, insp2)

        # Invalid combinations fail validation cleanly
        for bad_argv in (
            ["metal", "list", "--bundle-id", "com.a.b", "--wireless"],
            ["metal", "pull", "--bundle-id", "com.a.b", "--name", "a.gputrace", "--wireless"],
            ["metal", "list", "--pid", "123"],
            ["metal", "capture", "--config", "c.json", "--method", "ue", "--wireless"],
            ["metal", "capture", "--bundle-id", "com.a.b", "--method", "gputools", "--project", "Demo"],
            ["metal", "capture", "--pid", "123", "--launch"],
            ["metal", "capture", "--bundle-id", "com.a.b", "--kill-existing"],
            ["metal", "inspect"],
            ["metal", "inspect", "demo.gputrace", "--bundle-id", "com.a.b"],
            ["metal", "inspect", "demo.gputrace", "--wireless"],
            ["metal", "probe", "--name", "a.gputrace"],
        ):
            parsed = cli.parse_args(bad_argv)
            with self.assertRaises(SystemExit, msg=f"expected error for {bad_argv}"):
                _validate_args(cli, parsed)

    async def test_metal_main_dispatches_inspect_offline(self):
        cli = parser()
        with tempfile.TemporaryDirectory() as tmp:
            trace_dir = Path(tmp) / "offline.gputrace"
            out_dir = Path(tmp) / "out"
            _build_synthetic_gputrace(trace_dir)
            args = cli.parse_args(["metal", "inspect", str(trace_dir), "--out", str(out_dir), "--json"])
            _validate_args(cli, args)
            await metal.main(args)
            self.assertTrue((out_dir / "gputrace-report.html").is_file())
            self.assertTrue((out_dir / "gputrace-summary.json").is_file())

    async def test_metal_main_dispatches_native_capture_with_inspect(self):
        cli = parser()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "run"
            trace_dir = out_dir / "captured.gputrace"

            async def fake_capture(dest, **kwargs):
                _build_synthetic_gputrace(trace_dir)
                return {
                    "method": "gputools",
                    "download": {"path": str(trace_dir), "bytes": 1234, "files": 5, "chunks": 1},
                }

            args = cli.parse_args(
                ["metal", "capture", "--bundle-id", "com.demo.game", "--launch", "--inspect", "--out", str(out_dir)]
            )
            _validate_args(cli, args)
            with patch.object(gputools_xpc, "capture_metal_frame", new=AsyncMock(side_effect=fake_capture)) as mock_cap:
                await metal.main(args)
            mock_cap.assert_awaited_once()
            self.assertTrue((out_dir / "report" / "gputrace-report.html").is_file())


if __name__ == "__main__":
    unittest.main()
