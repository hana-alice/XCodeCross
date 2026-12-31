"""100% offline Windows `.gputrace` parser and report generator (no macOS / Xcode / Pillow required).

Parses Apple Metal GPU trace bundles produced by Xcode or `xcross instruments metal capture`:
- `metadata` plist
- `index` (`xdic`) + `store0` (zlib) including `DYGTDeviceInfo` / `DYGTMTLDeviceProfile`
- `MTSP` command & resource streams (`capture`, `unsorted-capture`, `device-resources-*`,
  `delta-device-resources-*`, `startup-*`)
- `MTLB` Metal shader libraries (vertex/fragment/compute/tile/mesh/object/visible/intersection)
- `CAMetalLayer-*` (`erutpac\\0`) rendered framebuffer images -> pure-Python PNG export
- Exports `gputrace-summary.json`, `passes.csv`, `draws.csv`, `resources.csv`, `shaders.csv`,
  `preview-*.png`, and a self-contained offline interactive `gputrace-report.html`.
"""

from __future__ import annotations

import base64
import csv
import html
import json
from pathlib import Path
import plistlib
import re
import struct
from typing import Any, Iterator
import zlib

from .gputools_xpc import decode_nskeyedarchive

MTL_SHADER_TYPES: dict[int, str] = {
    0: "vertex",
    1: "fragment",
    2: "compute",
    3: "visible",
    4: "intersection",
    5: "mesh",
    6: "object",
}

MTL_PRIMITIVE_TYPES: dict[int, str] = {
    0: "point",
    1: "line",
    2: "lineStrip",
    3: "triangle",
    4: "triangleStrip",
}

MTL_INDEX_TYPES: dict[int, str] = {
    0: "uint16",
    1: "uint32",
}

MTL_TEXTURE_TYPES: dict[int, str] = {
    0: "1D",
    1: "1DArray",
    2: "2D",
    3: "2DArray",
    4: "2DMultisample",
    5: "Cube",
    6: "CubeArray",
    7: "3D",
    8: "2DMultisampleArray",
    9: "TextureBuffer",
}

MTL_PIXEL_FORMATS: dict[int, str] = {
    0: "Invalid",
    1: "A8Unorm",
    10: "R8Unorm",
    11: "R8Unorm_sRGB",
    12: "R8Snorm",
    13: "R8Uint",
    14: "R8Sint",
    20: "R16Unorm",
    22: "R16Snorm",
    23: "R16Uint",
    24: "R16Sint",
    25: "R16Float",
    30: "RG8Unorm",
    31: "RG8Unorm_sRGB",
    32: "RG8Snorm",
    33: "RG8Uint",
    34: "RG8Sint",
    40: "B5G6R5Unorm",
    41: "A1BGR5Unorm",
    42: "ABGR4Unorm",
    43: "BGR5A1Unorm",
    53: "R32Uint",
    54: "R32Sint",
    55: "R32Float",
    60: "RG16Unorm",
    62: "RG16Snorm",
    63: "RG16Uint",
    64: "RG16Sint",
    65: "RG16Float",
    70: "RGBA8Unorm",
    71: "RGBA8Unorm_sRGB",
    72: "RGBA8Snorm",
    73: "RGBA8Uint",
    74: "RGBA8Sint",
    80: "BGRA8Unorm",
    81: "BGRA8Unorm_sRGB",
    90: "RGB10A2Unorm",
    91: "RGB10A2Uint",
    92: "RG11B10Float",
    93: "RGB9E5Float",
    94: "BGR10A2Unorm",
    103: "RG32Uint",
    104: "RG32Sint",
    105: "RG32Float",
    110: "RGBA16Unorm",
    112: "RGBA16Snorm",
    113: "RGBA16Uint",
    114: "RGBA16Sint",
    115: "RGBA16Float",
    123: "RGBA32Uint",
    124: "RGBA32Sint",
    125: "RGBA32Float",
    130: "BC1_RGBA",
    131: "BC1_RGBA_sRGB",
    132: "BC2_RGBA",
    133: "BC2_RGBA_sRGB",
    134: "BC3_RGBA",
    135: "BC3_RGBA_sRGB",
    140: "BC4_RUnorm",
    141: "BC4_RSnorm",
    142: "BC5_RGUnorm",
    143: "BC5_RGSnorm",
    150: "BC6H_RGBFloat",
    151: "BC6H_RGBUfloat",
    152: "BC7_RGBAUnorm",
    153: "BC7_RGBAUnorm_sRGB",
    180: "ETC2_RGB8",
    181: "ETC2_RGB8_sRGB",
    182: "ETC2_RGB8A1",
    183: "ETC2_RGB8A1_sRGB",
    186: "ASTC_4x4_sRGB",
    187: "ASTC_5x4_sRGB",
    188: "ASTC_5x5_sRGB",
    189: "ASTC_6x5_sRGB",
    190: "ASTC_6x6_sRGB",
    192: "ASTC_8x5_sRGB",
    193: "ASTC_8x6_sRGB",
    194: "ASTC_8x8_sRGB",
    195: "ASTC_10x5_sRGB",
    196: "ASTC_10x6_sRGB",
    197: "ASTC_10x8_sRGB",
    198: "ASTC_10x10_sRGB",
    199: "ASTC_12x10_sRGB",
    200: "ASTC_12x12_sRGB",
    204: "ASTC_4x4_LDR",
    205: "ASTC_5x4_LDR",
    206: "ASTC_5x5_LDR",
    207: "ASTC_6x5_LDR",
    208: "ASTC_6x6_LDR",
    210: "ASTC_8x5_LDR",
    211: "ASTC_8x6_LDR",
    212: "ASTC_8x8_LDR",
    213: "ASTC_10x5_LDR",
    214: "ASTC_10x6_LDR",
    215: "ASTC_10x8_LDR",
    216: "ASTC_10x10_LDR",
    217: "ASTC_12x10_LDR",
    218: "ASTC_12x12_LDR",
    250: "Depth16Unorm",
    252: "Depth32Float",
    253: "Stencil8",
    255: "Depth24Unorm_Stencil8",
    260: "Depth32Float_Stencil8",
    261: "X32_Stencil8",
    262: "X24_Stencil8",
    550: "BGRA10_XR",
    551: "BGRA10_XR_sRGB",
    552: "BGR10_XR",
    553: "BGR10_XR_sRGB",
}

# Verified DYMTL / MTSP function IDs (observed directly in iOS 26.0.1 Metal traces)
MTSP_FN_NAMES: dict[int, str] = {
    -16372: "MTLBuffer.setLabel:",
    -16368: "MTLBuffer.newTextureWithDescriptor:offset:bytesPerRow:",
    -16367: "MTLResource.setPurgeableState:",
    -16365: "MTLCommandBuffer.setLabel:",
    -16363: "MTLCommandBuffer.commit",
    -16361: "MTLCommandBuffer.enqueue",
    -16359: "MTLCommandBuffer.presentDrawable:",
    -16356: "MTLCommandBuffer.addCompletedHandler:",
    -16355: "MTLCommandBuffer.blitCommandEncoder",
    -16354: "MTLCommandBuffer.computeCommandEncoder",
    -16353: "MTLCommandBuffer.renderCommandEncoderWithDescriptor:",
    -16352: "MTLCommandBuffer.parallelRenderCommandEncoderWithDescriptor:",
    -16315: "MTLDevice.newCommandQueue",
    -16314: "MTLDevice.newBufferWithLength:options:",
    -16313: "MTLDevice.newBufferWithBytes:length:options:",
    -16311: "MTLDevice.newDepthStencilStateWithDescriptor:",
    -16310: "MTLDevice.newTextureWithDescriptor:",
    -16309: "MTLDevice.newSamplerStateWithDescriptor:",
    -16306: "MTLDevice.newLibraryWithData:error:",
    -16305: "MTLDevice.newLibraryWithSource:options:error:",
    -16303: "MTLDevice.newRenderPipelineStateWithDescriptor:error:",
    -16302: "MTLDevice.newRenderPipelineStateWithDescriptor:options:reflection:error:",
    -16299: "MTLDevice.newComputePipelineStateWithFunction:error:",
    -16298: "MTLDevice.newComputePipelineStateWithFunction:options:reflection:error:",
    -16292: "MTLLibrary.setLabel:",
    -16290: "MTLLibrary.newFunctionWithName:",
    -16281: "MTLRenderCommandEncoder.setLabel:",
    -16280: "MTLRenderCommandEncoder.endEncoding",
    -16279: "MTLRenderCommandEncoder.setRenderPipelineState:",
    -16278: "MTLRenderCommandEncoder.setVertexBuffer:offset:atIndex:",
    -16270: "MTLRenderCommandEncoder.setViewport:",
    -16269: "MTLRenderCommandEncoder.setFrontFacingWinding:",
    -16268: "MTLRenderCommandEncoder.setCullMode:",
    -16266: "MTLRenderCommandEncoder.setDepthBias:slopeScale:clamp:",
    -16265: "MTLRenderCommandEncoder.setScissorRect:",
    -16264: "MTLRenderCommandEncoder.setTriangleFillMode:",
    -16263: "MTLRenderCommandEncoder.setFragmentBuffer:offset:atIndex:",
    -16261: "MTLRenderCommandEncoder.setFragmentTexture:atIndex:",
    -16259: "MTLRenderCommandEncoder.setFragmentSamplerState:atIndex:",
    -16255: "MTLRenderCommandEncoder.setBlendColorRed:green:blue:alpha:",
    -16254: "MTLRenderCommandEncoder.setDepthStencilState:",
    -16253: "MTLRenderCommandEncoder.setStencilReferenceValue:",
    -16252: "MTLRenderCommandEncoder.setVisibilityResultMode:offset:",
    -16251: "MTLRenderCommandEncoder.drawPrimitives:vertexStart:vertexCount:",
    -16250: "MTLRenderCommandEncoder.drawPrimitives:vertexStart:vertexCount:instanceCount:",
    -16249: "MTLRenderCommandEncoder.drawIndexedPrimitives:indexCount:indexType:indexBuffer:indexBufferOffset:instanceCount:",
    -16248: "MTLRenderCommandEncoder.drawIndexedPrimitives:indexCount:indexType:indexBuffer:indexBufferOffset:",
    -16244: "MTLCommandEncoder.pushDebugGroup:",
    -16243: "MTLCommandEncoder.popDebugGroup",
    -16240: "MTLTexture.setLabel:",
    -16225: "MTLRenderCommandEncoder.setVertexBytes:length:atIndex:",
    -16224: "MTLRenderCommandEncoder.setVertexBufferOffset:atIndex:",
    -16223: "MTLRenderCommandEncoder.setFragmentBytes:length:atIndex:",
    -16222: "MTLRenderCommandEncoder.setFragmentBufferOffset:atIndex:",
    -16196: "MTLTexture.newTextureViewWithPixelFormat:textureType:levels:slices:",
    -16143: "MTLRenderCommandEncoder.setTileBytes:length:atIndex:",
    -16142: "MTLRenderCommandEncoder.setTileBuffer:offset:atIndex:",
    -16137: "MTLRenderCommandEncoder.dispatchThreadsPerTile:",
    -16128: "MTLDevice.newFence",
    -16126: "MTLRenderCommandEncoder.updateFence:afterStages:",
    -16125: "MTLRenderCommandEncoder.waitForFence:beforeStages:",
    -16091: "MTLDevice.newRenderPipelineStateWithTileDescriptor:error:",
    -16090: "MTLDevice.newRenderPipelineStateWithTileDescriptor:options:reflection:error:",
    -16073: "MTLCaptureScope.setLabel:",
    -16071: "MTLCaptureScope.beginScope",
    -16070: "MTLCaptureScope.endScope",
    -15701: "MTLCommandQueue.commandBufferWithDescriptor:",
    -10240: "GTBufferDataUpload",
    -10236: "GTTextureRegionUpload",
    -7167: "CAMetalDrawable.texture",
    -7166: "CAMetalLayer.nextDrawable",
    -7165: "CAMetalLayer.setPixelFormat:",
    -7164: "CAMetalLayer.setDrawableSize:",
    -7161: "CAMetalDrawable.present",
}

_ARRAY_FMT: dict[str, tuple[str, int]] = {
    "ul": ("<Q", 8),
    "uw": ("<Q", 8),
    "l": ("<q", 8),
    "ui": ("<I", 4),
    "i": ("<i", 4),
    "f": ("<f", 4),
    "d": ("<d", 8),
    "us": ("<H", 2),
    "s": ("<h", 2),
    "uc": ("<B", 1),
    "c": ("<b", 1),
    "b": ("<B", 1),
    "C": ("<Q", 8),
    "t": ("<Q", 8),
    "p": ("<Q", 8),
}


def pixel_format_name(fmt_id: int) -> str:
    return MTL_PIXEL_FORMATS.get(int(fmt_id), f"MTLPixelFormat({fmt_id})")


def estimate_triangles(prim_type: int, vertex_or_index_count: int, instances: int = 1) -> int:
    inst = max(int(instances), 1)
    n = max(int(vertex_or_index_count), 0)
    if prim_type == 3:  # triangle
        return (n // 3) * inst
    if prim_type == 4:  # triangleStrip
        return max(n - 2, 0) * inst
    return 0


def load_xdic_store(trace_dir: Path) -> dict[str, bytes]:
    """Read `index` (`xdic`) + `store0` (and any `storeN`) entries into memory."""
    idx_path = trace_dir / "index"
    if not idx_path.is_file():
        return {}
    ib = idx_path.read_bytes()
    if len(ib) < 20 or ib[:4] != b"xdic":
        return {}
    _, _, nbuckets, nentries, _ = struct.unpack_from("<4sIIII", ib, 0)
    entries_off = 20 + nbuckets * 12
    name_lens_off = entries_off + nentries * 24
    str_off = name_lens_off + nentries * 2
    if str_off > len(ib):
        return {}
    name_lens = struct.unpack_from(f"<{nentries}H", ib, name_lens_off)
    stores: dict[int, bytes] = {}
    out: dict[str, bytes] = {}
    pos = str_off
    for i in range(nentries):
        nlen = name_lens[i]
        raw_name = ib[pos : pos + nlen]
        pos += nlen
        name = raw_name.rstrip(b"\x00").decode("utf-8", errors="replace")
        _uncomp, comp_sz, offset, flags, store_idx = struct.unpack_from("<IIQII", ib, entries_off + i * 24)
        if store_idx not in stores:
            sp = trace_dir / f"store{store_idx}"
            stores[store_idx] = sp.read_bytes() if sp.is_file() else b""
        sdata = stores[store_idx]
        if offset + comp_sz > len(sdata):
            continue
        chunk = sdata[offset : offset + comp_sz]
        if flags & 1:
            try:
                out[name] = zlib.decompress(chunk)
            except zlib.error:
                out[name] = chunk
        else:
            out[name] = chunk
    return out


def parse_mtsp_record(rec: bytes) -> dict[str, Any]:
    """Decode one binary MTSP record using its self-describing argument type signature."""
    rec_len, fn_id = struct.unpack_from("<Ii", rec, 0)
    flags = struct.unpack_from("<I", rec, 32)[0] if len(rec) >= 36 else 0
    if len(rec) <= 36:
        return {"fn": fn_id, "sig": "", "flags": flags, "args": [], "ret": None, "backtraceDepth": 0}
    try:
        nul = rec.index(b"\x00", 36)
    except ValueError:
        return {"fn": fn_id, "sig": "", "flags": flags, "args": [], "ret": None, "backtraceDepth": 0}
    sig = rec[36:nul].decode("ascii", errors="replace")
    p = (nul + 1 + 3) & ~3
    args: list[Any] = []
    i = 0
    ok = True
    while i < len(sig) and p <= len(rec):
        ch = sig[i]
        if ch == "@":
            j = i + 1
            while j < len(sig) and sig[j].isdigit():
                j += 1
            count = int(sig[i + 1 : j]) if j > i + 1 else 0
            if sig[j : j + 2] in _ARRAY_FMT:
                et = sig[j : j + 2]
                i = j + 2
            else:
                et = sig[j : j + 1]
                i = j + 1
            fmt, sz = _ARRAY_FMT.get(et, ("<Q", 8))
            if sz >= 4:
                p = (p + 3) & ~3
            elif sz == 2:
                p = (p + 1) & ~1
            if p + count * sz > len(rec):
                ok = False
                break
            arr = [struct.unpack_from(fmt, rec, p + k * sz)[0] for k in range(count)]
            p += count * sz
            args.append(arr)
            continue

        if sig[i : i + 2] in ("ul", "uw", "ui", "us", "uc"):
            tok = sig[i : i + 2]
            i += 2
        elif ch in ("U", "S") and i + 1 < len(sig) and sig[i + 1] == "<":
            end_b = sig.find(">", i)
            if end_b == -1:
                ok = False
                break
            tok = sig[i : end_b + 1]
            i = end_b + 1
        else:
            tok = ch
            i += 1

        if tok in ("C", "t", "ul", "uw", "w", "p"):
            p = (p + 3) & ~3
            if p + 8 > len(rec):
                ok = False
                break
            args.append(struct.unpack_from("<Q", rec, p)[0])
            p += 8
        elif tok == "l":
            p = (p + 3) & ~3
            if p + 8 > len(rec):
                ok = False
                break
            args.append(struct.unpack_from("<q", rec, p)[0])
            p += 8
        elif tok == "ui":
            p = (p + 3) & ~3
            if p + 4 > len(rec):
                ok = False
                break
            args.append(struct.unpack_from("<I", rec, p)[0])
            p += 4
        elif tok == "i":
            p = (p + 3) & ~3
            if p + 4 > len(rec):
                ok = False
                break
            args.append(struct.unpack_from("<i", rec, p)[0])
            p += 4
        elif tok == "f":
            p = (p + 3) & ~3
            if p + 4 > len(rec):
                ok = False
                break
            args.append(struct.unpack_from("<f", rec, p)[0])
            p += 4
        elif tok == "d":
            p = (p + 3) & ~3
            if p + 8 > len(rec):
                ok = False
                break
            args.append(struct.unpack_from("<d", rec, p)[0])
            p += 8
        elif tok == "us":
            p = (p + 1) & ~1
            if p + 2 > len(rec):
                ok = False
                break
            args.append(struct.unpack_from("<H", rec, p)[0])
            p += 2
        elif tok == "s":
            p = (p + 1) & ~1
            if p + 2 > len(rec):
                ok = False
                break
            args.append(struct.unpack_from("<h", rec, p)[0])
            p += 2
        elif tok in ("b", "B", "c", "uc"):
            if p + 1 > len(rec):
                ok = False
                break
            args.append(rec[p])
            p += 1
        elif tok == "S" or tok.startswith("U"):
            p = (p + 3) & ~3
            if p >= len(rec):
                ok = False
                break
            try:
                nul2 = rec.index(b"\x00", p)
            except ValueError:
                ok = False
                break
            args.append(rec[p:nul2].decode("utf-8", errors="replace"))
            p = (nul2 + 1 + 3) & ~3
        else:
            ok = False
            break

    ret_val = None
    bt_depth = 0
    if ok:
        p = (p + 3) & ~3
        if (flags & 1) and p < len(rec):
            try:
                nul3 = rec.index(b"\x00", p)
                ret_sig = rec[p:nul3].decode("ascii", errors="replace")
                p = (nul3 + 1 + 3) & ~3
                if ret_sig in ("t", "C", "ul", "uw", "l", "w", "p") and p + 8 <= len(rec):
                    ret_val = struct.unpack_from("<Q", rec, p)[0]
                    p += 8
                elif ret_sig in ("ui", "i") and p + 4 <= len(rec):
                    ret_val = struct.unpack_from("<I", rec, p)[0]
                    p += 4
                elif ret_sig in ("b", "B", "c", "uc") and p + 1 <= len(rec):
                    ret_val = rec[p]
                    p = (p + 1 + 3) & ~3
            except ValueError:
                pass
        if (flags & 8) and p + 8 <= len(rec):
            bt_depth, _ptr_sz = struct.unpack_from("<II", rec, p)

    return {
        "fn": fn_id,
        "sig": sig,
        "flags": flags,
        "args": args,
        "ret": ret_val,
        "backtraceDepth": int(bt_depth),
    }


def iter_mtsp_file(path: Path) -> Iterator[dict[str, Any]]:
    """Yield decoded MTSP records from an `MTSP` stream file."""
    data = path.read_bytes()
    if len(data) < 8 or data[:4] != b"MTSP":
        return
    off = 8
    total = len(data)
    while off + 8 <= total:
        rec_len = struct.unpack_from("<I", data, off)[0]
        if rec_len < 8 or off + rec_len > total:
            break
        yield parse_mtsp_record(data[off : off + rec_len])
        off += rec_len


def parse_mtlb_functions(data: bytes) -> list[dict[str, Any]]:
    """Parse shader function entries from an Apple `MTLB` Metal binary library."""
    if len(data) < 88 or data[:4] != b"MTLB":
        return []
    hdr = struct.unpack_from("<4sHHBBBBHHQQQQQQQQQ", data, 0)
    fl_off, fl_sz = int(hdr[10]), int(hdr[11])
    if fl_off <= 0 or fl_off + fl_sz > len(data):
        return []
    pos = fl_off
    end = fl_off + fl_sz
    # Some metallib versions start the function list with a 4-byte count/prefix before entry_sz
    if pos + 8 <= end and data[pos + 4 : pos + 8] != b"NAME":
        if pos + 12 <= end and data[pos + 8 : pos + 12] == b"NAME":
            pos += 4
    funcs: list[dict[str, Any]] = []
    while pos + 4 <= end:
        entry_sz = struct.unpack_from("<I", data, pos)[0]
        if entry_sz < 4 or pos + entry_sz > end:
            break
        cur = pos + 4
        eend = pos + entry_sz
        fn: dict[str, Any] = {}
        while cur + 4 <= eend:
            tag = data[cur : cur + 4]
            cur += 4
            if tag == b"ENDT":
                break
            if cur + 2 > eend:
                break
            tlen = struct.unpack_from("<H", data, cur)[0]
            cur += 2
            val = data[cur : cur + tlen]
            cur += tlen
            if tag == b"NAME":
                fn["name"] = val.rstrip(b"\x00").decode("utf-8", errors="replace")
            elif tag == b"TYPE":
                code = val[0] if val else -1
                fn["typeCode"] = code
                fn["stage"] = MTL_SHADER_TYPES.get(code, f"type_{code}")
            elif tag == b"HASH":
                fn["hash"] = val.hex()
        if fn.get("name"):
            funcs.append(fn)
        pos += entry_sz
    return funcs


def parse_erutpac_header(data: bytes) -> dict[str, Any] | None:
    """Parse an `erutpac\\0` Metal texture/drawable capture header."""
    if len(data) < 80 or data[:8] != b"erutpac\x00":
        return None
    ver, hdr_sz, _u0, fmt, width, height, depth, bpr, plen, _u7 = struct.unpack_from("<II8Q", data, 8)
    if width == 0 or height == 0 or plen == 0 or plen > len(data):
        return None
    return {
        "version": int(ver),
        "headerSize": int(hdr_sz),
        "pixelFormat": int(fmt),
        "pixelFormatName": pixel_format_name(int(fmt)),
        "width": int(width),
        "height": int(height),
        "depth": int(depth),
        "bytesPerRow": int(bpr),
        "pixelByteLength": int(plen),
        "pixelOffset": len(data) - int(plen),
    }


def _encode_png(width: int, height: int, scanlines: bytes, *, color_type: int) -> bytes:
    """Pure-Python stdlib PNG encoder (color_type=2 for RGB, 6 for RGBA)."""

    def chunk(ctype: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    idat = zlib.compress(scanlines, level=6)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def decode_erutpac_to_png(data: bytes, *, force_opaque: bool = False) -> tuple[bytes, dict[str, Any]] | None:
    """Decode an 8-bit BGRA/RGBA `erutpac\\0` image file directly into PNG bytes."""
    hdr = parse_erutpac_header(data)
    if hdr is None:
        return None
    fmt = hdr["pixelFormat"]
    if fmt not in (70, 71, 80, 81):  # RGBA8 / BGRA8 (linear or sRGB)
        return None
    w, h, bpr = hdr["width"], hdr["height"], hdr["bytesPerRow"]
    if bpr < w * 4:
        return None
    px = memoryview(data)[hdr["pixelOffset"] : hdr["pixelOffset"] + hdr["pixelByteLength"]]
    if len(px) < h * bpr:
        return None
    is_bgra = fmt in (80, 81)
    # Detect opaque swapchains that write alpha=0 across the entire drawable
    opaque = force_opaque or (max(px[3::4]) == 0)

    parts: list[bytes] = []
    if opaque:
        for y in range(h):
            src = px[y * bpr : y * bpr + w * 4]
            row = bytearray(1 + w * 3)
            if is_bgra:
                row[1::3] = src[2::4]
                row[2::3] = src[1::4]
                row[3::3] = src[0::4]
            else:
                row[1::3] = src[0::4]
                row[2::3] = src[1::4]
                row[3::3] = src[2::4]
            parts.append(bytes(row))
        return _encode_png(w, h, b"".join(parts), color_type=2), hdr

    for y in range(h):
        src = px[y * bpr : y * bpr + w * 4]
        row = bytearray(1 + w * 4)
        if is_bgra:
            row[1::4] = src[2::4]
            row[2::4] = src[1::4]
            row[3::4] = src[0::4]
            row[4::4] = src[3::4]
        else:
            row[1:] = src
        parts.append(bytes(row))
    return _encode_png(w, h, b"".join(parts), color_type=6), hdr


def _decode_texture_descriptor(blob: bytes) -> dict[str, Any]:
    if len(blob) < 96:
        return {}
    u64s = struct.unpack_from("<12Q", blob, 0)
    if u64s[0] != 115:  # 's'
        return {}
    return {
        "textureType": MTL_TEXTURE_TYPES.get(u64s[1], f"type_{u64s[1]}"),
        "pixelFormat": int(u64s[2]),
        "pixelFormatName": pixel_format_name(u64s[2]),
        "width": int(u64s[3]),
        "height": int(u64s[4]),
        "depth": int(u64s[5]),
        "mipmapLevels": int(u64s[6]),
        "sampleCount": int(u64s[7]),
        "arrayLength": int(u64s[8]),
        "usage": int(u64s[11]),
    }


def _decode_render_pipeline_descriptor(blob: bytes, fn_by_handle: dict[int, str]) -> dict[str, Any]:
    if len(blob) < 24:
        return {}
    tag, v_handle, f_handle = struct.unpack_from("<3Q", blob, 0)
    if tag != 115:
        return {}
    v_name = fn_by_handle.get(v_handle, "")
    f_name = fn_by_handle.get(f_handle, "")
    if not v_name and not f_name:
        ascii_names = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[A-Za-z_][A-Za-z0-9_]{3,}", blob[24:])]
        if ascii_names:
            v_name = ascii_names[0]
            if len(ascii_names) > 1:
                f_name = ascii_names[1]
    return {
        "kind": "render",
        "vertexHandle": v_handle,
        "fragmentHandle": f_handle,
        "vertexShader": v_name,
        "fragmentShader": f_name,
    }


def _decode_tile_pipeline_descriptor(blob: bytes, fn_by_handle: dict[int, str]) -> dict[str, Any]:
    if len(blob) < 32:
        return {}
    tag = struct.unpack_from("<Q", blob, 0)[0]
    if tag != 115:
        return {}
    # Find the tile function handle inside u64 slots or fallback to inline ASCII name
    u64s = struct.unpack_from("<" + "Q" * min(12, len(blob) // 8), blob, 0)
    tile_handle = 0
    tile_name = ""
    for val in u64s[1:]:
        if val in fn_by_handle:
            tile_handle = val
            tile_name = fn_by_handle[val]
            break
    if not tile_name:
        ascii_names = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[A-Za-z_][A-Za-z0-9_]{3,}", blob[8:64])]
        if ascii_names:
            tile_name = ascii_names[0]
    return {
        "kind": "tile",
        "tileHandle": tile_handle,
        "tileShader": tile_name,
    }


def _decode_device_info(store: dict[str, bytes]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("(device info)", "(control device info)"):
        blob = store.get(key)
        if not blob or not blob.startswith(b"bplist"):
            continue
        try:
            d = decode_nskeyedarchive(blob)
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        # Extract platform/product/OS/screen/GPU profile fields cleanly
        if d.get("name"):
            out["deviceName"] = str(d["name"])
        if d.get("productType"):
            out["productType"] = str(d["productType"])
        if d.get("version"):
            out["iosVersion"] = str(d["version"])
        if d.get("build"):
            out["iosBuild"] = str(d["build"])
        if d.get("metalVersion"):
            out["metalVersion"] = str(d["metalVersion"])
        screen = d.get("mainScreenDescriptor")
        if isinstance(screen, dict):
            out["screen"] = {
                "width": screen.get("width"),
                "height": screen.get("height"),
                "scale": screen.get("scale"),
            }
        profiles = d.get("profiles") or []
        if isinstance(profiles, list):
            for prof in profiles:
                if isinstance(prof, dict) and prof.get("name"):
                    out["gpuName"] = str(prof["name"])
                    if isinstance(prof.get("supportedGPUFamilies"), list):
                        out["supportedGPUFamilies"] = [int(x) for x in prof["supportedGPUFamilies"] if isinstance(x, int)]
                    break
        if out:
            break
    if "gpuName" not in out:
        pblob = store.get("(device profile)")
        if pblob and pblob.startswith(b"bplist"):
            try:
                pdec = decode_nskeyedarchive(pblob)
            except Exception:
                pdec = None
            profs = pdec if isinstance(pdec, list) else ([pdec] if isinstance(pdec, dict) else [])
            for prof in profs:
                if isinstance(prof, dict) and prof.get("name"):
                    out["gpuName"] = str(prof["name"])
                    if isinstance(prof.get("supportedGPUFamilies"), list):
                        out["supportedGPUFamilies"] = [int(x) for x in prof["supportedGPUFamilies"] if isinstance(x, int)]
                    break
    return out


def parse_gputrace(trace_dir: Path) -> dict[str, Any]:
    """Parse a `.gputrace` directory into a comprehensive, device-agnostic structured summary."""
    trace_dir = Path(trace_dir)
    if not trace_dir.is_dir():
        raise FileNotFoundError(f"未找到 .gputrace 目录: {trace_dir}")

    # 1. File inventory & total bundle size
    file_sizes: dict[str, int] = {}
    mtlb_files: list[Path] = []
    erutpac_files: list[Path] = []
    mtsp_files: list[Path] = []
    for child in sorted(trace_dir.iterdir()):
        if not child.is_file():
            continue
        sz = child.stat().st_size
        file_sizes[child.name] = sz
        with child.open("rb") as fh:
            magic = fh.read(8)
        if magic.startswith(b"MTSP"):
            mtsp_files.append(child)
        elif magic.startswith(b"MTLB"):
            mtlb_files.append(child)
        elif magic == b"erutpac\x00":
            erutpac_files.append(child)

    # 2. Metadata plist
    metadata: dict[str, Any] = {}
    meta_path = trace_dir / "metadata"
    if meta_path.is_file():
        try:
            raw_meta = plistlib.loads(meta_path.read_bytes())
            if isinstance(raw_meta, dict):
                metadata = {
                    k: (v.hex() if isinstance(v, bytes) else v)
                    for k, v in raw_meta.items()
                    if isinstance(v, (str, int, float, bool, list, dict, bytes))
                }
        except Exception:
            metadata = {}

    # 3. xdic + store0
    store = load_xdic_store(trace_dir)
    device_info = _decode_device_info(store)

    # 4. MTLB shader libraries
    shader_libs: list[dict[str, Any]] = []
    shaders: list[dict[str, Any]] = []
    stage_counts: dict[str, int] = {}
    for mf in mtlb_files:
        fns = parse_mtlb_functions(mf.read_bytes())
        lib_stages: dict[str, int] = {}
        for fn in fns:
            st = str(fn.get("stage") or "unknown")
            lib_stages[st] = lib_stages.get(st, 0) + 1
            stage_counts[st] = stage_counts.get(st, 0) + 1
            shaders.append(
                {
                    "library": mf.name,
                    "name": fn["name"],
                    "stage": st,
                    "hash": fn.get("hash", ""),
                    "usedInFrame": False,
                }
            )
        shader_libs.append(
            {
                "file": mf.name,
                "sizeBytes": file_sizes.get(mf.name, 0),
                "functionCount": len(fns),
                "stages": lib_stages,
            }
        )

    # 5. Parse device-resources-* & delta-device-resources-* & startup-* first to build handle tables
    fn_by_handle: dict[int, str] = {}
    textures: dict[int, dict[str, Any]] = {}
    buffers: dict[int, dict[str, Any]] = {}
    pipelines: dict[int, dict[str, Any]] = {}
    samplers: set[int] = set()
    depth_stencils: set[int] = set()
    labels: dict[int, str] = {}
    drawable_size: list[float] | None = None
    drawable_pixel_format: int | None = None

    def register_resource_record(rec: dict[str, Any]) -> None:
        nonlocal drawable_size, drawable_pixel_format
        fn = rec["fn"]
        args = rec["args"]
        ret = rec["ret"]
        if fn == -16290 and ret and len(args) >= 2 and isinstance(args[1], str):
            fn_by_handle[int(ret)] = args[1]
        elif fn == -16310 and ret and len(args) >= 2 and isinstance(args[1], str):
            desc = _decode_texture_descriptor(store.get(args[1], b""))
            textures[int(ret)] = {
                "handle": hex(int(ret)),
                "kind": "MTLTexture",
                "label": labels.get(int(ret), ""),
                **desc,
                "diskFiles": [],
                "diskBytes": 0,
            }
        elif fn == -16368 and ret and len(args) >= 4 and isinstance(args[1], str):
            desc = _decode_texture_descriptor(store.get(args[1], b""))
            textures[int(ret)] = {
                "handle": hex(int(ret)),
                "kind": "MTLTexture(Buffer)",
                "label": labels.get(int(ret), ""),
                **desc,
                "diskFiles": [],
                "diskBytes": 0,
            }
        elif fn == -16196 and ret and len(args) >= 3:
            src_tex = textures.get(int(args[0]), {})
            textures[int(ret)] = {
                "handle": hex(int(ret)),
                "kind": "MTLTextureView",
                "label": labels.get(int(ret), ""),
                "pixelFormat": int(args[1]),
                "pixelFormatName": pixel_format_name(int(args[1])),
                "textureType": MTL_TEXTURE_TYPES.get(int(args[2]), f"type_{args[2]}"),
                "width": src_tex.get("width", 0),
                "height": src_tex.get("height", 0),
                "depth": src_tex.get("depth", 1),
                "mipmapLevels": 1,
                "diskFiles": [],
                "diskBytes": 0,
            }
        elif fn == -7167 and ret:
            textures.setdefault(
                int(ret),
                {
                    "handle": hex(int(ret)),
                    "kind": "CAMetalDrawable",
                    "label": labels.get(int(ret), "CAMetalLayer Drawable"),
                    "width": int(drawable_size[0]) if drawable_size else 0,
                    "height": int(drawable_size[1]) if drawable_size else 0,
                    "depth": 1,
                    "pixelFormat": drawable_pixel_format or 80,
                    "pixelFormatName": pixel_format_name(drawable_pixel_format or 80),
                    "textureType": "2D",
                    "mipmapLevels": 1,
                    "diskFiles": [],
                    "diskBytes": 0,
                },
            )
        elif fn == -16314 and ret and len(args) >= 2:
            buffers[int(ret)] = {
                "handle": hex(int(ret)),
                "kind": "MTLBuffer",
                "label": labels.get(int(ret), ""),
                "lengthBytes": int(args[1]),
                "diskFiles": [],
                "diskBytes": 0,
            }
        elif fn == -16313 and ret and len(args) >= 3:
            file_key = args[1] if isinstance(args[1], str) else ""
            sz = int(args[2])
            buffers[int(ret)] = {
                "handle": hex(int(ret)),
                "kind": "MTLBuffer",
                "label": labels.get(int(ret), ""),
                "lengthBytes": sz,
                "diskFiles": [file_key] if file_key and file_key in file_sizes else [],
                "diskBytes": file_sizes.get(file_key, 0) if file_key else 0,
            }
        elif fn in (-16303, -16302) and ret and len(args) >= 2 and isinstance(args[1], str):
            pinfo = _decode_render_pipeline_descriptor(store.get(args[1], b""), fn_by_handle)
            pipelines[int(ret)] = {"handle": hex(int(ret)), "label": labels.get(int(ret), ""), **pinfo}
        elif fn in (-16091, -16090) and ret and len(args) >= 2 and isinstance(args[1], str):
            pinfo = _decode_tile_pipeline_descriptor(store.get(args[1], b""), fn_by_handle)
            pipelines[int(ret)] = {"handle": hex(int(ret)), "label": labels.get(int(ret), ""), **pinfo}
        elif fn in (-16299, -16298) and ret and len(args) >= 2:
            fn_h = int(args[1])
            pipelines[int(ret)] = {
                "handle": hex(int(ret)),
                "kind": "compute",
                "label": labels.get(int(ret), ""),
                "computeHandle": fn_h,
                "computeShader": fn_by_handle.get(fn_h, ""),
            }
        elif fn == -16309 and ret:
            samplers.add(int(ret))
        elif fn == -16311 and ret:
            depth_stencils.add(int(ret))
        elif fn in (-16240, -16372) and len(args) >= 2 and isinstance(args[1], str):
            h = int(args[0])
            labels[h] = args[1]
            if h in textures:
                textures[h]["label"] = args[1]
            if h in buffers:
                buffers[h]["label"] = args[1]
        elif fn == -10240 and len(args) >= 5 and isinstance(args[2], str):
            buf_h = int(args[1])
            fkey = args[2]
            if buf_h in buffers and fkey in file_sizes and fkey not in buffers[buf_h]["diskFiles"]:
                buffers[buf_h]["diskFiles"].append(fkey)
                buffers[buf_h]["diskBytes"] += file_sizes[fkey]
        elif fn == -10236 and len(args) >= 5 and isinstance(args[4], str):
            tex_h = int(args[0])
            fkey = args[4]
            if tex_h in textures and fkey in file_sizes and fkey not in textures[tex_h]["diskFiles"]:
                textures[tex_h]["diskFiles"].append(fkey)
                textures[tex_h]["diskBytes"] += file_sizes[fkey]
        elif fn == -7164 and len(args) >= 2 and isinstance(args[1], list) and len(args[1]) >= 2:
            drawable_size = [float(args[1][0]), float(args[1][1])]
        elif fn == -7165 and len(args) >= 2:
            drawable_pixel_format = int(args[1])

    # Process startup / device-resources / delta-device-resources before capture
    ordered_pre = sorted(
        [
            p
            for p in mtsp_files
            if p.name.startswith(("startup-", "device-resources-", "delta-device-resources-"))
        ],
        key=lambda p: (0 if p.name.startswith("startup-") else 1 if p.name.startswith("device-") else 2, p.name),
    )
    stream_stats: dict[str, int] = {}
    for sp in ordered_pre:
        cnt = 0
        for rec in iter_mtsp_file(sp):
            cnt += 1
            register_resource_record(rec)
        stream_stats[sp.name] = cnt

    # 6. Parse `capture` (primary GPU frame command stream)
    command_buffers: list[dict[str, Any]] = []
    cb_by_handle: dict[int, dict[str, Any]] = {}
    passes: list[dict[str, Any]] = []
    pass_by_enc: dict[int, dict[str, Any]] = {}
    enc_state: dict[int, dict[str, Any]] = {}
    draws: list[dict[str, Any]] = []
    used_shader_names: set[str] = set()
    fn_histogram: dict[str, int] = {}

    capture_path = trace_dir / "capture"
    if capture_path.is_file():
        cap_cnt = 0
        for rec in iter_mtsp_file(capture_path):
            cap_cnt += 1
            fn = rec["fn"]
            args = rec["args"]
            ret = rec["ret"]
            fn_name = MTSP_FN_NAMES.get(fn, f"fn_{fn}")
            fn_histogram[fn_name] = fn_histogram.get(fn_name, 0) + 1

            # Also register any resources created inline during the captured frame
            register_resource_record(rec)

            if fn == -15701 and ret:
                cb_h = int(ret)
                cb = {
                    "index": len(command_buffers),
                    "handle": hex(cb_h),
                    "label": "",
                    "committed": False,
                    "presentedDrawable": False,
                    "passCount": 0,
                    "drawCount": 0,
                    "dispatchCount": 0,
                }
                command_buffers.append(cb)
                cb_by_handle[cb_h] = cb
            elif fn == -16365 and len(args) >= 2 and isinstance(args[1], str):
                cb = cb_by_handle.get(int(args[0]))
                if cb is not None:
                    cb["label"] = args[1]
            elif fn == -16363 and args:
                cb = cb_by_handle.get(int(args[0]))
                if cb is not None:
                    cb["committed"] = True
            elif fn == -16359 and args:
                cb = cb_by_handle.get(int(args[0]))
                if cb is not None:
                    cb["presentedDrawable"] = True
            elif fn in (-16353, -16354, -16355) and ret and args:
                cb_h = int(args[0])
                enc_h = int(ret)
                cb = cb_by_handle.get(cb_h)
                if cb is None:
                    cb = {
                        "index": len(command_buffers),
                        "handle": hex(cb_h),
                        "label": "",
                        "committed": False,
                        "presentedDrawable": False,
                        "passCount": 0,
                        "drawCount": 0,
                        "dispatchCount": 0,
                    }
                    command_buffers.append(cb)
                    cb_by_handle[cb_h] = cb
                cb["passCount"] += 1
                enc_kind = (
                    "render" if fn == -16353 else ("compute" if fn == -16354 else "blit")
                )
                targets: list[dict[str, Any]] = []
                if fn == -16353 and len(args) >= 2 and isinstance(args[1], str):
                    rpd = store.get(args[1], b"")
                    if len(rpd) >= 32:
                        u64s = struct.unpack_from("<" + "Q" * (len(rpd) // 8), rpd, 0)
                        seen_t: set[int] = set()
                        for val in u64s[2:]:
                            if val in textures and val not in seen_t:
                                seen_t.add(val)
                                t = textures[val]
                                targets.append(
                                    {
                                        "handle": hex(val),
                                        "label": t.get("label", ""),
                                        "width": t.get("width", 0),
                                        "height": t.get("height", 0),
                                        "pixelFormat": t.get("pixelFormatName", ""),
                                    }
                                )
                p_obj = {
                    "index": len(passes),
                    "commandBufferIndex": cb["index"],
                    "commandBufferLabel": cb["label"],
                    "encoderHandle": hex(enc_h),
                    "kind": enc_kind,
                    "label": "",
                    "debugGroups": [],
                    "renderTargets": targets,
                    "drawCount": 0,
                    "dispatchCount": 0,
                    "triangleCount": 0,
                    "ended": False,
                }
                passes.append(p_obj)
                pass_by_enc[enc_h] = p_obj
                enc_state[enc_h] = {
                    "groupStack": [],
                    "pso": None,
                    "viewport": None,
                    "scissor": None,
                    "cullMode": None,
                    "fragTextures": {},
                    "vertBuffers": {},
                    "fragBuffers": {},
                }
            elif fn == -16281 and len(args) >= 2 and isinstance(args[1], str):
                p_obj = pass_by_enc.get(int(args[0]))
                if p_obj is not None:
                    p_obj["label"] = args[1]
            elif fn == -16280 and args:
                p_obj = pass_by_enc.get(int(args[0]))
                if p_obj is not None:
                    p_obj["ended"] = True
            elif fn == -16244 and len(args) >= 2 and isinstance(args[1], str):
                st = enc_state.get(int(args[0]))
                p_obj = pass_by_enc.get(int(args[0]))
                if st is not None:
                    st["groupStack"].append(args[1])
                if p_obj is not None and args[1] not in p_obj["debugGroups"]:
                    p_obj["debugGroups"].append(args[1])
            elif fn == -16243 and args:
                st = enc_state.get(int(args[0]))
                if st is not None and st["groupStack"]:
                    st["groupStack"].pop()
            elif fn == -16279 and len(args) >= 2:
                st = enc_state.get(int(args[0]))
                if st is not None:
                    st["pso"] = int(args[1])
            elif fn == -16270 and len(args) >= 2 and isinstance(args[1], list):
                st = enc_state.get(int(args[0]))
                if st is not None:
                    st["viewport"] = [round(float(x), 2) for x in args[1][:4]]
            elif fn == -16265 and len(args) >= 2 and isinstance(args[1], list):
                st = enc_state.get(int(args[0]))
                if st is not None:
                    st["scissor"] = [int(x) for x in args[1][:4]]
            elif fn == -16268 and len(args) >= 2:
                st = enc_state.get(int(args[0]))
                if st is not None:
                    st["cullMode"] = int(args[1])
            elif fn == -16261 and len(args) >= 3:
                st = enc_state.get(int(args[0]))
                if st is not None:
                    st["fragTextures"][int(args[2])] = int(args[1])
            elif fn == -16278 and len(args) >= 4:
                st = enc_state.get(int(args[0]))
                if st is not None:
                    st["vertBuffers"][int(args[3])] = int(args[1])
            elif fn == -16263 and len(args) >= 4:
                st = enc_state.get(int(args[0]))
                if st is not None:
                    st["fragBuffers"][int(args[3])] = int(args[1])
            elif fn in (-16249, -16248, -16251, -16250) and args:
                enc_h = int(args[0])
                p_obj = pass_by_enc.get(enc_h)
                st = enc_state.get(enc_h, {"groupStack": [], "pso": None, "viewport": None, "fragTextures": {}, "vertBuffers": {}, "fragBuffers": {}})
                pso = pipelines.get(st["pso"], {}) if st["pso"] else {}
                v_sh = pso.get("vertexShader", "")
                f_sh = pso.get("fragmentShader", "")
                if v_sh:
                    used_shader_names.add(v_sh)
                if f_sh:
                    used_shader_names.add(f_sh)
                prim_code = int(args[1]) if len(args) >= 2 else 3
                if fn in (-16249, -16248):
                    count = int(args[2]) if len(args) >= 3 else 0
                    idx_type = MTL_INDEX_TYPES.get(int(args[3]), str(args[3])) if len(args) >= 4 else ""
                    instances = int(args[6]) if fn == -16249 and len(args) >= 7 else 1
                    call_kind = "drawIndexed"
                else:
                    count = int(args[3]) if len(args) >= 4 else 0
                    idx_type = ""
                    instances = int(args[4]) if fn == -16250 and len(args) >= 5 else 1
                    call_kind = "drawPrimitives"
                tris = estimate_triangles(prim_code, count, instances)
                row = {
                    "index": len(draws),
                    "passIndex": p_obj["index"] if p_obj else -1,
                    "passLabel": p_obj["label"] if p_obj else "",
                    "debugGroup": " / ".join(st["groupStack"]),
                    "call": call_kind,
                    "primitive": MTL_PRIMITIVE_TYPES.get(prim_code, str(prim_code)),
                    "count": count,
                    "indexType": idx_type,
                    "instances": instances,
                    "triangles": tris,
                    "viewport": st["viewport"],
                    "psoHandle": hex(st["pso"]) if st["pso"] else "",
                    "vertexShader": v_sh,
                    "fragmentShader": f_sh,
                    "tileOrComputeShader": "",
                    "boundFragmentTextures": len(st["fragTextures"]),
                    "boundBuffers": len(st["vertBuffers"]) + len(st["fragBuffers"]),
                    "backtraceDepth": rec["backtraceDepth"],
                }
                draws.append(row)
                if p_obj is not None:
                    p_obj["drawCount"] += 1
                    p_obj["triangleCount"] += tris
                    cb = command_buffers[p_obj["commandBufferIndex"]]
                    cb["drawCount"] += 1
            elif fn == -16137 and len(args) >= 2:
                enc_h = int(args[0])
                p_obj = pass_by_enc.get(enc_h)
                st = enc_state.get(enc_h, {"groupStack": [], "pso": None, "viewport": None, "fragTextures": {}, "vertBuffers": {}, "fragBuffers": {}})
                pso = pipelines.get(st["pso"], {}) if st["pso"] else {}
                t_sh = pso.get("tileShader", "") or pso.get("computeShader", "")
                if t_sh:
                    used_shader_names.add(t_sh)
                tpt = args[1] if isinstance(args[1], list) else []
                row = {
                    "index": len(draws),
                    "passIndex": p_obj["index"] if p_obj else -1,
                    "passLabel": p_obj["label"] if p_obj else "",
                    "debugGroup": " / ".join(st["groupStack"]),
                    "call": "dispatchThreadsPerTile",
                    "primitive": "tile",
                    "count": int(tpt[0] * tpt[1] * tpt[2]) if len(tpt) >= 3 else 0,
                    "indexType": "x".join(str(x) for x in tpt),
                    "instances": 1,
                    "triangles": 0,
                    "viewport": st["viewport"],
                    "psoHandle": hex(st["pso"]) if st["pso"] else "",
                    "vertexShader": "",
                    "fragmentShader": "",
                    "tileOrComputeShader": t_sh,
                    "boundFragmentTextures": len(st["fragTextures"]),
                    "boundBuffers": len(st["vertBuffers"]) + len(st["fragBuffers"]),
                    "backtraceDepth": rec["backtraceDepth"],
                }
                draws.append(row)
                if p_obj is not None:
                    p_obj["dispatchCount"] += 1
                    cb = command_buffers[p_obj["commandBufferIndex"]]
                    cb["dispatchCount"] += 1
        stream_stats["capture"] = cap_cnt

    # Mark used shaders across all parsed metallib functions
    for sh in shaders:
        if sh["name"] in used_shader_names:
            sh["usedInFrame"] = True

    # Refresh command buffer labels onto passes (in case setLabel happened after encoder creation)
    for p_obj in passes:
        cb_idx = p_obj["commandBufferIndex"]
        if 0 <= cb_idx < len(command_buffers):
            p_obj["commandBufferLabel"] = command_buffers[cb_idx]["label"]

    # 7. Parse erutpac headers for CAMetalLayer-* and MTLTexture-* preview candidates
    previews: list[dict[str, Any]] = []
    for ef in erutpac_files:
        hdr = parse_erutpac_header(ef.read_bytes())
        if hdr is None:
            continue
        is_layer = ef.name.startswith("CAMetalLayer-")
        previews.append(
            {
                "file": ef.name,
                "isSwapchain": is_layer,
                "sizeBytes": file_sizes.get(ef.name, 0),
                "decodableToPng": hdr["pixelFormat"] in (70, 71, 80, 81),
                **hdr,
            }
        )
    previews.sort(key=lambda r: (not r["isSwapchain"], -r["sizeBytes"], r["file"]))

    # 8. Build consolidated resource list
    resources: list[dict[str, Any]] = []
    for tex in textures.values():
        resources.append(
            {
                "kind": tex["kind"],
                "handle": tex["handle"],
                "label": tex.get("label", ""),
                "width": tex.get("width", 0),
                "height": tex.get("height", 0),
                "depth": tex.get("depth", 1),
                "pixelFormat": tex.get("pixelFormatName", ""),
                "textureType": tex.get("textureType", ""),
                "mipmapLevels": tex.get("mipmapLevels", 1),
                "lengthBytes": 0,
                "diskBytes": tex.get("diskBytes", 0),
                "diskFiles": tex.get("diskFiles", []),
            }
        )
    for buf in buffers.values():
        resources.append(
            {
                "kind": buf["kind"],
                "handle": buf["handle"],
                "label": buf.get("label", ""),
                "width": 0,
                "height": 0,
                "depth": 0,
                "pixelFormat": "",
                "textureType": "",
                "mipmapLevels": 0,
                "lengthBytes": buf.get("lengthBytes", 0),
                "diskBytes": buf.get("diskBytes", 0),
                "diskFiles": buf.get("diskFiles", []),
            }
        )
    resources.sort(key=lambda r: (-max(r["lengthBytes"], r["diskBytes"]), r["kind"], r["handle"]))

    total_draw_calls = sum(1 for d in draws if d["call"] != "dispatchThreadsPerTile")
    total_dispatches = sum(1 for d in draws if d["call"] == "dispatchThreadsPerTile")
    total_triangles = sum(int(d["triangles"]) for d in draws)
    total_bundle_bytes = sum(file_sizes.values())

    return {
        "traceName": trace_dir.name,
        "tracePath": str(trace_dir.resolve()),
        "bundle": {
            "fileCount": len(file_sizes),
            "totalBytes": total_bundle_bytes,
            "storeEntries": len(store),
            "streams": stream_stats,
        },
        "metadata": metadata,
        "device": device_info,
        "frame": {
            "capturedFrames": int(metadata.get("DYCaptureEngine.captured_frames_count") or 1),
            "drawableSize": drawable_size,
            "drawablePixelFormat": pixel_format_name(drawable_pixel_format) if drawable_pixel_format else None,
            "commandBufferCount": len(command_buffers),
            "passCount": len(passes),
            "drawCallCount": total_draw_calls,
            "dispatchCount": total_dispatches,
            "triangleCount": total_triangles,
            "textureCount": len(textures),
            "bufferCount": len(buffers),
            "pipelineCount": len(pipelines),
            "samplerCount": len(samplers),
            "depthStencilStateCount": len(depth_stencils),
            "shaderLibraryCount": len(shader_libs),
            "shaderFunctionCount": len(shaders),
            "usedShaderCount": len(used_shader_names),
            "shaderStages": stage_counts,
        },
        "commandBuffers": command_buffers,
        "passes": passes,
        "draws": draws,
        "pipelines": list(pipelines.values()),
        "resources": resources,
        "shaderLibraries": shader_libs,
        "shaders": shaders,
        "previews": previews,
        "topMetalCalls": sorted(fn_histogram.items(), key=lambda kv: -kv[1])[:30],
    }


def _fmt_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if val < 1024.0 or unit == "GiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{n} B"


def _render_html(summary: dict[str, Any], embedded_previews: list[dict[str, Any]]) -> str:
    """Render a self-contained, XSS-escaped offline HTML GPU Frame Inspector."""
    esc = html.escape
    frame = summary["frame"]
    dev = summary["device"]
    bundle = summary["bundle"]

    preview_html = ""
    if embedded_previews:
        cards = []
        for pv in embedded_previews:
            cards.append(
                f'<div class="preview-card">'
                f'<div class="preview-meta"><strong>{esc(pv["file"])}</strong> · '
                f'{pv["width"]}×{pv["height"]} · {esc(pv["pixelFormatName"])}</div>'
                f'<img src="data:image/png;base64,{pv["b64"]}" alt="{esc(pv["file"])}" />'
                f"</div>"
            )
        preview_html = f'<section class="card"><h2>Captured Frame Preview</h2><div class="preview-grid">{"".join(cards)}</div></section>'

    # Pass table rows
    pass_rows = []
    for p in summary["passes"]:
        t_desc = ", ".join(
            f'{t["width"]}×{t["height"]} {t["pixelFormat"]}' + (f' ({t["label"]})' if t["label"] else "")
            for t in p["renderTargets"]
        )
        groups = " → ".join(p["debugGroups"][:4])
        if len(p["debugGroups"]) > 4:
            groups += f" (+{len(p['debugGroups']) - 4})"
        pass_rows.append(
            "<tr>"
            f'<td>#{p["index"]}</td>'
            f'<td><span class="badge">{esc(p["kind"])}</span></td>'
            f'<td>{esc(p["label"] or p["commandBufferLabel"] or p["encoderHandle"])}</td>'
            f'<td class="muted">{esc(groups)}</td>'
            f'<td class="muted">{esc(t_desc or "-")}</td>'
            f'<td class="num">{p["drawCount"]}</td>'
            f'<td class="num">{p["dispatchCount"]}</td>'
            f'<td class="num">{p["triangleCount"]:,}</td>'
            "</tr>"
        )

    # Draw table rows (embed up to 1500 directly in DOM, full set in draws.csv)
    draw_rows = []
    for d in summary["draws"][:1500]:
        vp = f'{d["viewport"][2]:.0f}×{d["viewport"][3]:.0f}' if d.get("viewport") and len(d["viewport"]) >= 4 else "-"
        sh = d["tileOrComputeShader"] or " / ".join(x for x in (d["vertexShader"], d["fragmentShader"]) if x) or "-"
        draw_rows.append(
            "<tr>"
            f'<td>#{d["index"]}</td>'
            f'<td>{esc(d["passLabel"] or f"Pass #{d['passIndex']}")}</td>'
            f'<td class="muted">{esc(d["debugGroup"] or "-")}</td>'
            f'<td><span class="badge">{esc(d["call"])}</span></td>'
            f'<td>{esc(d["primitive"])}</td>'
            f'<td class="num">{d["count"]:,}</td>'
            f'<td class="num">{d["instances"]}</td>'
            f'<td class="num">{d["triangles"]:,}</td>'
            f'<td class="num">{esc(vp)}</td>'
            f'<td class="mono">{esc(sh)}</td>'
            "</tr>"
        )

    # Resource table rows (top 400 by size)
    res_rows = []
    for r in summary["resources"][:400]:
        dims = (
            f'{r["width"]}×{r["height"]}' + (f'×{r["depth"]}' if r["depth"] > 1 else "")
            if r["width"] > 0
            else "-"
        )
        res_rows.append(
            "<tr>"
            f'<td><span class="badge">{esc(r["kind"])}</span></td>'
            f'<td class="mono">{esc(r["handle"])}</td>'
            f'<td>{esc(r["label"] or "-")}</td>'
            f'<td class="num">{esc(dims)}</td>'
            f'<td>{esc(r["pixelFormat"] or "-")}</td>'
            f'<td class="num">{_fmt_bytes(r["lengthBytes"]) if r["lengthBytes"] else "-"}</td>'
            f'<td class="num">{_fmt_bytes(r["diskBytes"]) if r["diskBytes"] else "-"}</td>'
            "</tr>"
        )

    # Shader library summary + used shaders
    lib_rows = []
    for lib in summary["shaderLibraries"]:
        st_str = ", ".join(f"{k}: {v}" for k, v in sorted(lib["stages"].items()))
        lib_rows.append(
            "<tr>"
            f'<td class="mono">{esc(lib["file"])}</td>'
            f'<td class="num">{_fmt_bytes(lib["sizeBytes"])}</td>'
            f'<td class="num">{lib["functionCount"]:,}</td>'
            f'<td>{esc(st_str)}</td>'
            "</tr>"
        )

    used_shader_rows = []
    for sh in [s for s in summary["shaders"] if s["usedInFrame"]][:300]:
        used_shader_rows.append(
            "<tr>"
            f'<td><span class="badge">{esc(sh["stage"])}</span></td>'
            f'<td class="mono">{esc(sh["name"])}</td>'
            f'<td class="mono muted">{esc(sh["library"])}</td>'
            "</tr>"
        )

    dev_line = " · ".join(
        x
        for x in (
            dev.get("gpuName"),
            dev.get("productType"),
            f'iOS {dev["iosVersion"]} ({dev.get("iosBuild", "")})' if dev.get("iosVersion") else "",
            f'Metal {dev["metalVersion"]}' if dev.get("metalVersion") else "",
            _fmt_bytes(bundle["totalBytes"]),
        )
        if x
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Metal GPU Frame Report — {esc(summary["traceName"])}</title>
<style>
  :root {{
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff; --green: #3fb950;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--text); font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
  header {{ margin-bottom: 20px; }}
  h1 {{ margin: 0 0 6px; font-size: 22px; }}
  h2 {{ margin: 0 0 12px; font-size: 16px; color: var(--accent); }}
  .subtitle {{ color: var(--muted); font-size: 13px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }}
  .kpi .label {{ font-size: 12px; color: var(--muted); }}
  .kpi .value {{ font-size: 22px; font-weight: 600; margin-top: 2px; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 18px; overflow-x: auto; }}
  .preview-grid {{ display: flex; flex-wrap: wrap; gap: 16px; }}
  .preview-card {{ max-width: 100%; }}
  .preview-card img {{ max-width: 100%; max-height: 420px; border: 1px solid var(--border); border-radius: 6px; background: #000; display: block; margin-top: 6px; }}
  .preview-meta {{ font-size: 12px; color: var(--muted); }}
  .filter-bar {{ margin-bottom: 10px; }}
  .filter-bar input {{ width: 320px; max-width: 100%; padding: 6px 10px; border-radius: 6px; border: 1px solid var(--border); background: var(--bg); color: var(--text); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; position: sticky; top: 0; background: var(--surface); }}
  tr:hover td {{ background: rgba(88, 166, 255, 0.06); }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }}
  .muted {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 1px 6px; border-radius: 10px; background: rgba(88,166,255,0.16); color: var(--accent); font-size: 11px; font-weight: 600; }}
</style>
</head>
<body>
<header>
  <h1>Metal GPU Frame Inspector — {esc(summary["traceName"])}</h1>
  <div class="subtitle">{esc(dev_line or summary["tracePath"])}</div>
</header>

<section class="kpis">
  <div class="kpi"><div class="label">Command Buffers</div><div class="value">{frame["commandBufferCount"]}</div></div>
  <div class="kpi"><div class="label">Passes / Encoders</div><div class="value">{frame["passCount"]}</div></div>
  <div class="kpi"><div class="label">Draw Calls</div><div class="value">{frame["drawCallCount"]:,}</div></div>
  <div class="kpi"><div class="label">Tile / Compute Dispatches</div><div class="value">{frame["dispatchCount"]:,}</div></div>
  <div class="kpi"><div class="label">Triangles</div><div class="value">{frame["triangleCount"]:,}</div></div>
  <div class="kpi"><div class="label">Textures / Buffers</div><div class="value">{frame["textureCount"]} / {frame["bufferCount"]}</div></div>
  <div class="kpi"><div class="label">Pipelines (PSO)</div><div class="value">{frame["pipelineCount"]}</div></div>
  <div class="kpi"><div class="label">Shaders (Used / Total)</div><div class="value">{frame["usedShaderCount"]} / {frame["shaderFunctionCount"]:,}</div></div>
</section>

{preview_html}

<section class="card">
  <h2>Render / Compute / Blit Passes ({len(summary["passes"])})</h2>
  <div class="filter-bar"><input type="search" placeholder="Filter passes..." oninput="filterTable('pass-table', this.value)" /></div>
  <table id="pass-table">
    <thead><tr><th>Pass</th><th>Kind</th><th>Label</th><th>Debug Groups</th><th>Targets</th><th class="num">Draws</th><th class="num">Dispatches</th><th class="num">Triangles</th></tr></thead>
    <tbody>{"".join(pass_rows) or '<tr><td colspan="8" class="muted">No passes recorded.</td></tr>'}</tbody>
  </table>
</section>

<section class="card">
  <h2>Draw Calls &amp; Dispatches ({len(summary["draws"])} total{", showing first 1500" if len(summary["draws"]) > 1500 else ""})</h2>
  <div class="filter-bar"><input type="search" placeholder="Filter draws, debug groups, or shaders..." oninput="filterTable('draw-table', this.value)" /></div>
  <table id="draw-table">
    <thead><tr><th>#</th><th>Pass</th><th>Debug Group</th><th>Call</th><th>Prim</th><th class="num">Count</th><th class="num">Inst</th><th class="num">Triangles</th><th class="num">Viewport</th><th>Shaders</th></tr></thead>
    <tbody>{"".join(draw_rows) or '<tr><td colspan="10" class="muted">No draw calls recorded.</td></tr>'}</tbody>
  </table>
</section>

<section class="card">
  <h2>Resources ({len(summary["resources"])} total{", showing top 400" if len(summary["resources"]) > 400 else ""})</h2>
  <div class="filter-bar"><input type="search" placeholder="Filter textures / buffers..." oninput="filterTable('res-table', this.value)" /></div>
  <table id="res-table">
    <thead><tr><th>Kind</th><th>Handle</th><th>Label</th><th class="num">Dimensions</th><th>Format</th><th class="num">Buffer Size</th><th class="num">Captured Bytes</th></tr></thead>
    <tbody>{"".join(res_rows) or '<tr><td colspan="7" class="muted">No resources recorded.</td></tr>'}</tbody>
  </table>
</section>

<section class="card">
  <h2>Metal Shader Libraries ({len(summary["shaderLibraries"])}) &amp; Active Frame Shaders ({len(used_shader_rows)})</h2>
  <table>
    <thead><tr><th>Library File</th><th class="num">Size</th><th class="num">Functions</th><th>Stage Breakdown</th></tr></thead>
    <tbody>{"".join(lib_rows) or '<tr><td colspan="4" class="muted">No MTLB shader libraries found.</td></tr>'}</tbody>
  </table>
  {f'<h3 style="margin-top:16px;font-size:14px;color:var(--muted)">Shaders Bound in Captured Frame</h3><table><thead><tr><th>Stage</th><th>Function Name</th><th>Library</th></tr></thead><tbody>{"".join(used_shader_rows)}</tbody></table>' if used_shader_rows else ''}
</section>

<script>
function filterTable(tableId, query) {{
  const q = (query || '').trim().toLowerCase();
  const rows = document.querySelectorAll('#' + tableId + ' tbody tr');
  for (const row of rows) {{
    row.style.display = !q || row.textContent.toLowerCase().includes(q) ? '' : 'none';
  }}
}}
</script>
</body>
</html>
"""


def export_gputrace_report(trace_dir: Path, out_dir: Path) -> dict[str, Any]:
    """Parse `trace_dir` and export JSON, CSVs, preview PNG(s), and offline HTML report into `out_dir`."""
    trace_dir = Path(trace_dir)
    out_dir = Path(out_dir)
    summary = parse_gputrace(trace_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Export preview PNGs (prefer CAMetalLayer swapchains, limit to 4 previews so report stays snappy)
    exported_previews: list[dict[str, Any]] = []
    embedded_previews: list[dict[str, Any]] = []
    for pv in summary["previews"]:
        if not pv.get("decodableToPng"):
            continue
        if len(exported_previews) >= 4:
            break
        src_path = trace_dir / pv["file"]
        decoded = decode_erutpac_to_png(src_path.read_bytes(), force_opaque=bool(pv.get("isSwapchain")))
        if decoded is None:
            continue
        png_bytes, hdr = decoded
        png_name = f"preview-{pv['file']}.png"
        png_path = out_dir / png_name
        png_path.write_bytes(png_bytes)
        exported_previews.append({"file": png_name, "source": pv["file"], "width": hdr["width"], "height": hdr["height"], "bytes": len(png_bytes)})
        embedded_previews.append(
            {
                "file": pv["file"],
                "width": hdr["width"],
                "height": hdr["height"],
                "pixelFormatName": hdr["pixelFormatName"],
                "b64": base64.b64encode(png_bytes).decode("ascii"),
            }
        )

    summary["exportedPreviews"] = exported_previews

    # 1. gputrace-summary.json (omit giant full shader list from summary json if huge? Keep compact + full shaders in shaders.csv)
    summary_for_json = dict(summary)
    if len(summary["shaders"]) > 2000:
        summary_for_json["shaders"] = [s for s in summary["shaders"] if s["usedInFrame"]]
        summary_for_json["shadersNote"] = (
            f"Summary JSON lists {len(summary_for_json['shaders'])} shaders bound in the frame; "
            f"all {len(summary['shaders'])} metallib functions are in shaders.csv."
        )
    (out_dir / "gputrace-summary.json").write_text(
        json.dumps(summary_for_json, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 2. passes.csv
    with (out_dir / "passes.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["passIndex", "commandBufferIndex", "commandBufferLabel", "kind", "label", "debugGroups", "targets", "draws", "dispatches", "triangles"])
        for p in summary["passes"]:
            targets = "; ".join(f"{t['width']}x{t['height']} {t['pixelFormat']} ({t['label'] or t['handle']})" for t in p["renderTargets"])
            w.writerow([
                p["index"],
                p["commandBufferIndex"],
                p["commandBufferLabel"],
                p["kind"],
                p["label"],
                " / ".join(p["debugGroups"]),
                targets,
                p["drawCount"],
                p["dispatchCount"],
                p["triangleCount"],
            ])

    # 3. draws.csv
    with (out_dir / "draws.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow([
            "index", "passIndex", "passLabel", "debugGroup", "call", "primitive",
            "count", "indexType", "instances", "triangles", "viewport",
            "psoHandle", "vertexShader", "fragmentShader", "tileOrComputeShader",
            "boundFragmentTextures", "boundBuffers", "backtraceDepth",
        ])
        for d in summary["draws"]:
            vp = ",".join(str(x) for x in d["viewport"]) if d.get("viewport") else ""
            w.writerow([
                d["index"], d["passIndex"], d["passLabel"], d["debugGroup"], d["call"], d["primitive"],
                d["count"], d["indexType"], d["instances"], d["triangles"], vp,
                d["psoHandle"], d["vertexShader"], d["fragmentShader"], d["tileOrComputeShader"],
                d["boundFragmentTextures"], d["boundBuffers"], d["backtraceDepth"],
            ])

    # 4. resources.csv
    with (out_dir / "resources.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["kind", "handle", "label", "width", "height", "depth", "pixelFormat", "textureType", "mipmapLevels", "lengthBytes", "diskBytes", "diskFiles"])
        for r in summary["resources"]:
            w.writerow([
                r["kind"], r["handle"], r["label"], r["width"], r["height"], r["depth"],
                r["pixelFormat"], r["textureType"], r["mipmapLevels"], r["lengthBytes"],
                r["diskBytes"], ";".join(r["diskFiles"]),
            ])

    # 5. shaders.csv
    with (out_dir / "shaders.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["library", "stage", "name", "hash", "usedInFrame"])
        for s in summary["shaders"]:
            w.writerow([s["library"], s["stage"], s["name"], s["hash"], "true" if s["usedInFrame"] else "false"])

    # 6. gputrace-report.html
    (out_dir / "gputrace-report.html").write_text(
        _render_html(summary, embedded_previews), encoding="utf-8"
    )

    return {
        "outDir": str(out_dir.resolve()),
        "summaryJson": str((out_dir / "gputrace-summary.json").resolve()),
        "reportHtml": str((out_dir / "gputrace-report.html").resolve()),
        "previews": exported_previews,
        "frame": summary["frame"],
        "device": summary["device"],
        "bundle": summary["bundle"],
    }
