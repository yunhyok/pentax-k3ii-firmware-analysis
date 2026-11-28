"""Standalone DNG Camera Profile (.dcp) generator for PENTAX K-3 II firmware 1.12.

SPDX-License-Identifier: GPL-2.0-only
Builds Lightroom camera profiles without the firmware binary using the
published numerical tables in `analysis/k3ii-color-tables.json`.
Requires Python standard library and NumPy only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))

from k3ii_color_engine import SLIDERS, TABLES, Engine  # noqa: E402

CAMERA_MODEL = "PENTAX K-3 II"
BASELINE_EXPOSURE_OFFSET = 0.5
LABELS = {
    "natural": "Natural",
    "bright": "Bright",
    "portrait": "Portrait",
    "landscape": "Landscape",
    "vibrant": "Vibrant",
    "radiant": "Radiant",
    "muted": "Muted",
    "bleach-bypass": "Bleach Bypass",
    "reversal-film": "Reversal Film",
    "monochrome": "Monochrome",
}

SRGB_TO_PCS = np.array([[0.4361, 0.3851, 0.1431], [0.2225, 0.7169, 0.0606], [0.0139, 0.0971, 0.7141]])
PROPHOTO_TO_PCS = np.array([[0.7977, 0.1352, 0.0313], [0.2880, 0.7119, 0.0001], [0.0000, 0.0000, 0.8249]])
ADOBE_TO_PCS = np.array([[0.6097, 0.2053, 0.1492], [0.3111, 0.6257, 0.0632], [0.0195, 0.0609, 0.7446]])
PCS_TO_PROPHOTO = np.linalg.inv(PROPHOTO_TO_PCS)
PROPHOTO_TO_SRGB = np.linalg.inv(SRGB_TO_PCS) @ PROPHOTO_TO_PCS
JFIF_DECODE = np.array([[1.0, 0.0, 1.402], [1.0, -0.344136, -0.714136], [1.0, 1.772, 0.0]])
ADOBE_GAMMA = 563.0 / 256.0


def _srgb_encode(x: np.ndarray) -> np.ndarray:
    a = np.abs(x)
    return np.sign(x) * np.where(a <= 0.0031308, 12.92 * a, 1.055 * np.power(np.maximum(a, 0.0031308), 1 / 2.4) - 0.055)


def _srgb_decode(y: np.ndarray) -> np.ndarray:
    a = np.abs(y)
    return np.sign(y) * np.where(a <= 0.0031308 * 12.92, a / 12.92, np.power((np.maximum(a, 0.04045) + 0.055) / 1.055, 2.4))


def _adobe_decode(y: np.ndarray) -> np.ndarray:
    return np.sign(y) * np.power(np.abs(y), ADOBE_GAMMA)


def _rgb_to_hsv(rgb: np.ndarray) -> np.ndarray:
    r, g, b = rgb[..., 0], rgb[..., 1], rgb[..., 2]
    v = np.max(rgb, axis=-1)
    gap = v - np.min(rgb, axis=-1)
    safe = np.where(gap > 0, gap, 1.0)
    h = np.where(r == v, (g - b) / safe, np.where(g == v, 2.0 + (b - r) / safe, 4.0 + (r - g) / safe))
    h = np.where(h < 0, h + 6.0, h)
    h = np.where(gap > 0, h, 0.0)
    s = np.where(gap > 0, gap / np.where(v > 0, v, 1.0), 0.0)
    return np.stack([h, s, v], axis=-1)


def _hsv_to_rgb(hsv: np.ndarray) -> np.ndarray:
    h, s, v = np.mod(hsv[..., 0], 6.0), hsv[..., 1], hsv[..., 2]
    i = np.floor(h).astype(int) % 6
    f = h - np.floor(h)
    p, q, t = v * (1.0 - s), v * (1.0 - s * f), v * (1.0 - s * (1.0 - f))
    r = np.choose(i, [v, q, p, p, t, v])
    g = np.choose(i, [t, v, v, q, p, p])
    b = np.choose(i, [p, p, t, v, v, q])
    return np.where((s > 0)[..., None], np.stack([r, g, b], axis=-1), v[..., None] * np.ones(3))


def _rgb_tone_inverse(rgb: np.ndarray, x: np.ndarray, y: np.ndarray) -> np.ndarray:
    rgb = np.clip(rgb, 0.0, 1.0)
    yy, idx = np.unique(y, return_index=True)
    xx = x[idx]
    order = np.argsort(rgb, axis=-1)
    low = np.take_along_axis(rgb, order[..., :1], axis=-1)
    mid = np.take_along_axis(rgb, order[..., 1:2], axis=-1)
    high = np.take_along_axis(rgb, order[..., 2:], axis=-1)
    new_low, new_high = np.interp(low, yy, xx), np.interp(high, yy, xx)
    span = high - low
    ratio = np.where(span > 0, (mid - low) / np.where(span > 0, span, 1.0), 0.0)
    out = np.empty_like(rgb)
    np.put_along_axis(out, order[..., :1], new_low, axis=-1)
    np.put_along_axis(out, order[..., 1:2], new_low + (new_high - new_low) * ratio, axis=-1)
    np.put_along_axis(out, order[..., 2:], new_high, axis=-1)
    return out


def _chroma_gain(luma: np.ndarray, offset: list[int], gain: list[int], border: list[int]) -> np.ndarray:
    y10 = np.asarray(luma, dtype=np.float64) * 1023.0
    out = offset[0] + gain[0] * y10 / 8.0
    for i, b in enumerate(border):
        out = np.where(y10 >= b, offset[i + 1] + gain[i + 1] * (y10 - b) / 8.0, out)
    return np.clip(out, 0.0, 1023.0) / 512.0


def _build_dcp(tags: dict) -> bytes:
    """Write a minimal big-/little-endian Adobe DNG Camera Profile TIFF."""
    entries = []
    payload = bytearray()

    def add_ascii(tag: int, text: str) -> None:
        raw = text.encode("utf-8") + b"\0"
        entries.append((tag, 2, len(raw), raw))

    def add_u16(tag: int, val: int) -> None:
        entries.append((tag, 3, 1, struct.pack("<H", val)))

    def add_u32(tag: int, vals: list[int]) -> None:
        entries.append((tag, 4, len(vals), struct.pack(f"<{len(vals)}I", *vals)))

    def add_rat(tag: int, vals: list[float]) -> None:
        raw = b"".join(struct.pack("<ii", round(v * 1_000_000), 1_000_000) for v in vals)
        entries.append((tag, 10, len(vals), raw))

    def add_f32(tag: int, vals: list[float]) -> None:
        entries.append((tag, 11, len(vals), struct.pack(f"<{len(vals)}f", *vals)))

    add_ascii(50708, CAMERA_MODEL)
    add_u16(50778, 17)
    add_u16(50779, 21)
    add_rat(50721, tags["ColorMatrix1"])
    add_rat(50722, tags["ColorMatrix2"])
    add_ascii(50936, tags["ProfileName"])
    add_f32(50940, [float(v) for pair in tags["ProfileToneCurve"] for v in pair])
    add_u32(50941, [0])
    add_ascii(50942, tags["ProfileCopyright"])
    add_rat(50964, tags["ForwardMatrix"])
    add_rat(50965, tags["ForwardMatrix"])
    add_u32(50981, tags["LookDims"])
    add_f32(50982, tags["LookData"])
    add_u32(51108, [1])
    add_rat(51109, [BASELINE_EXPOSURE_OFFSET])
    add_u32(51110, [1])

    entries.sort(key=lambda item: item[0])
    ifd_offset = 8
    data_start = ifd_offset + 2 + 12 * len(entries) + 4
    directory = bytearray(struct.pack("<H", len(entries)))
    for tag, kind, count, raw in entries:
        if len(raw) <= 4:
            directory.extend(struct.pack("<HHI", tag, kind, count) + raw.ljust(4, b"\0"))
        else:
            directory.extend(struct.pack("<HHII", tag, kind, count, data_start + len(payload)))
            payload.extend(raw)
            if len(payload) % 2:
                payload.append(0)
    directory.extend(struct.pack("<I", 0))
    return b"II\x52\x43\x08\x00\x00\x00" + bytes(directory) + bytes(payload)


def make_profile(engine: Engine, mode: str, sliders: dict | None = None,
                 color_space: str = "srgb", dims: tuple[int, int, int] = (90, 30, 30),
                 name: str | None = None) -> tuple[bytes, dict]:
    """Generate a Lightroom .dcp profile for one K-3 II Custom Image setting."""
    if mode not in LABELS:
        raise ValueError(f"{mode}: unsupported Custom Image")
    sliders = sliders or {}
    factory = engine.factory_settings(mode)
    effective = engine.settings(mode, **{k: factory[k] if sliders.get(k) is None else sliders[k] for k in SLIDERS})
    suffix = "".join(f" {k[:3]}{v:+d}" for k, v in effective.items() if v != (factory[k] or 0))
    if color_space == "adobergb":
        suffix += " (AdobeRGB)"
    profile_name = name or f"K-3 II Firmware {LABELS[mode]}{suffix}"

    cc0 = np.array(engine.cc0(mode, effective["saturation"], adobe_rgb=color_space == "adobergb"), dtype=np.float64).reshape(3, 3) / 256.0
    yc = np.array(engine.yc(mode, effective["hue"]), dtype=np.float64).reshape(3, 3) / 4096.0
    curve = np.array(engine.gamma(mode, effective["key"], effective["contrast"], effective["highlight"], effective["shadow"]), dtype=np.float64)
    common = np.array(engine.common_matrix(), dtype=np.float64)
    to_pcs = ADOBE_TO_PCS if color_space == "adobergb" else SRGB_TO_PCS
    decode_fn = _adobe_decode if color_space == "adobergb" else _srgb_decode

    x = np.linspace(0.0, 1.0, 257)
    grid = np.arange(256, dtype=np.float64)
    y = decode_fn(np.minimum(np.interp(x * 256.0, grid, curve) / 16384.0, 1.0))
    y[0], y[-1] = 0.0, 1.0
    y = np.maximum.accumulate(np.clip(y, 0.0, 1.0))

    hue_n, sat_n, val_n = dims
    vv, hh, ss = np.meshgrid(_srgb_decode(np.arange(val_n) / (val_n - 1)),
                             np.arange(hue_n) * (6.0 / hue_n),
                             np.arange(sat_n) / (sat_n - 1), indexing="ij")
    p = _hsv_to_rgb(np.stack([hh, ss, vv], axis=-1))
    camera_rgb = np.clip(p @ (np.linalg.inv(common) @ PROPHOTO_TO_SRGB).T, 0.0, None)
    mat_out = np.clip(camera_rgb @ cc0.T, 0.0, 1.0)
    enc_rgb = np.minimum(np.interp(mat_out * 256.0, grid, curve) / 16384.0, 1.0)
    ycc = enc_rgb @ yc.T
    csp = engine.tables["chroma_suppress"]
    if engine.modes[mode]["chroma_fixed"]:
        ycc = np.concatenate([ycc[..., :1], np.zeros_like(ycc[..., 1:])], axis=-1)
    else:
        gain = _chroma_gain(np.clip(ycc[..., 0], 0.0, 1.0), csp["offset"], csp["gain"], csp["border"])[..., None]
        ycc = np.concatenate([ycc[..., :1], ycc[..., 1:] * gain], axis=-1)
    ycc = np.concatenate([np.clip(ycc[..., :1], 0.0, 1.0), np.clip(ycc[..., 1:], -0.5, 0.5)], axis=-1)
    jpeg = np.clip(ycc @ JFIF_DECODE.T, 0.0, 1.0)
    target = np.clip(decode_fn(jpeg) @ (PCS_TO_PROPHOTO @ to_pcs).T, 0.0, 1.0)
    q = _rgb_tone_inverse(target, x, y)
    hsv_p, hsv_q = _rgb_to_hsv(p), _rgb_to_hsv(q)
    shift = np.where((hsv_q[..., 0] - hsv_p[..., 0]) * 60.0 > 180.0,
                     (hsv_q[..., 0] - hsv_p[..., 0]) * 60.0 - 360.0,
                     np.where((hsv_q[..., 0] - hsv_p[..., 0]) * 60.0 < -180.0,
                              (hsv_q[..., 0] - hsv_p[..., 0]) * 60.0 + 360.0,
                              (hsv_q[..., 0] - hsv_p[..., 0]) * 60.0))
    shift = np.where(hsv_q[..., 1] <= 1e-9, 0.0, shift)
    sat_scale = np.where(hsv_p[..., 1] > 0, hsv_q[..., 1] / np.where(hsv_p[..., 1] > 0, hsv_p[..., 1], 1.0), 1.0)
    enc_p, enc_q = _srgb_encode(hsv_p[..., 2]), _srgb_encode(hsv_q[..., 2])
    val_scale = np.where(enc_p > 0, enc_q / np.where(enc_p > 0, enc_p, 1.0), 1.0)
    data = np.stack([shift, sat_scale, val_scale], axis=-1)
    data[0] = data[1]
    if engine.modes[mode]["chroma_fixed"]:
        data[..., 0], data[..., 1] = 0.0, 0.0
    data[:, :, 0, 0], data[:, :, 0, 1], data[:, :, 0, 2] = data[:, :, 1, 0], data[:, :, 1, 1], 1.0

    cm1, cm2 = engine.dng_color_matrices()
    forward = SRGB_TO_PCS @ common
    dcp_bytes = _build_dcp({
        "ProfileName": profile_name,
        "ProfileCopyright": "Derived from PENTAX K-3 II firmware 1.12 colour tables (pentax-k3ii-firmware-analysis)",
        "ColorMatrix1": [v for row in cm1 for v in row],
        "ColorMatrix2": [v for row in cm2 for v in row],
        "ForwardMatrix": [v for row in forward.tolist() for v in row],
        "ProfileToneCurve": [[float(a), float(b)] for a, b in zip(x, y)],
        "LookDims": [hue_n, sat_n, val_n],
        "LookData": [float(v) for v in data.astype(np.float32).reshape(-1)],
    })
    return dcp_bytes, {
        "mode": mode,
        "profile_name": profile_name,
        "color_space": color_space,
        "dcp_bytes": len(dcp_bytes),
        "dcp_sha256": hashlib.sha256(dcp_bytes).hexdigest(),
    }


def _self_test() -> dict:
    engine = Engine.load()
    dcp_bytes, report = make_profile(engine, "natural", dims=(12, 5, 5))
    if dcp_bytes[:8] != b"II\x52\x43\x08\x00\x00\x00" or b"PENTAX K-3 II\x00" not in dcp_bytes:
        raise ValueError("self-test DCP header or camera model missing")
    count = struct.unpack_from("<H", dcp_bytes, 8)[0]
    for index in range(count):
        tag, _, cnt, val_or_off = struct.unpack_from("<HHII", dcp_bytes, 10 + 12 * index)
        if tag >= 50708 and val_or_off < len(dcp_bytes) and cnt > 1 and val_or_off % 2 != 0:
            raise ValueError(f"odd TIFF offset for tag {tag}")
    return {"status": "passed", "self_test": report}


def _write_new_bytes(path: Path, payload: bytes) -> None:
    if path.exists():
        raise FileExistsError(f"{path} already exists")
    tmp = None
    try:
        with NamedTemporaryFile("wb", dir=path.parent, delete=False) as handle:
            tmp = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--mode", choices=sorted(LABELS))
    group.add_argument("--all", action="store_true")
    group.add_argument("--self-test", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--output-dir", type=Path)
    for slider in SLIDERS:
        parser.add_argument(f"--{slider}", type=int, choices=range(-4, 5), metavar="-4..4")
    parser.add_argument("--color-space", choices=("srgb", "adobergb"), default="srgb")
    parser.add_argument("--tables", type=Path, default=TABLES)
    args = parser.parse_args()
    try:
        if args.self_test:
            print(json.dumps(_self_test(), indent=2))
            return
        engine = Engine.load(args.tables)
        sliders = {name: getattr(args, name) for name in SLIDERS}
        if args.all:
            if not args.output_dir:
                raise ValueError("--all requires --output-dir")
            args.output_dir.mkdir(parents=True, exist_ok=True)
            tail = "-adobergb" if args.color_space == "adobergb" else ""
            reports = []
            for mode in LABELS:
                data, report = make_profile(engine, mode, sliders, args.color_space)
                target = args.output_dir / f"k3ii-firmware-{mode}{tail}.dcp"
                _write_new_bytes(target, data)
                report["file"] = target.name
                reports.append(report)
            print(json.dumps({"profiles": reports}, indent=2))
        else:
            if not args.output or args.output.suffix.lower() != ".dcp":
                raise ValueError("--mode requires --output ending in .dcp")
            data, report = make_profile(engine, args.mode, sliders, args.color_space)
            _write_new_bytes(args.output, data)
            print(json.dumps(report, indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Profile build failed: {error}\n")


if __name__ == "__main__":
    main()
