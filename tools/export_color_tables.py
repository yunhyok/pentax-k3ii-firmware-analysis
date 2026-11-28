"""Export the colour tables of the PENTAX K-3 II firmware 1.12 to JSON.

SPDX-License-Identifier: GPL-2.0-only
Reads the numerical tables from a user-supplied decoded firmware image
(`.private/decoded/decoded.bin`) and writes deterministic JSON.

    python tools/export_color_tables.py .private/decoded/decoded.bin --output analysis/k3ii-color-tables.json
    python tools/export_color_tables.py .private/decoded/decoded.bin --compare analysis/k3ii-color-tables.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

sys.path.insert(0, str(Path(__file__).resolve().parent))

import k3ii_tuning_emulator as emulator  # noqa: E402

COLOR_SPACE_MATRIX = 0x02A2C6AE   # 9 x i16 (Q13: 1.0 = 8192), linear sRGB -> AdobeRGB
HUE_RIGHT_MATRIX = 0x02A2C6C0     # 9 x i16 (Q12: 1.0 = 4096), RGB -> YCbCr
TONING_CB_CR_SRGB = 0x02A2C50A    # 9 x i16 Cb followed by 9 x i16 Cr (14-bit: 16384 = full range)
KEY_TABLE = 0x02A1E698            # 9 x i32
CURVE_FAMILIES = 0x4041ACCC       # 3 rows x 5 curve pointers in .data
TRANSITION_WEIGHTS = 0x02A31CD0   # 97 x u16
CURVE_NORMALISER = 0x02A31D92     # 1 x u16 (64)
REVERSAL_BOUNDS = 0x02A1E6BC      # 7 x u32
REVERSAL_CURVES = 0x4041AD14      # 7 curve pointers in .data
CSY_ROM = 0x02A2C034              # 18 x i32 (ctl, 5 borders, 6 offsets, 6 slopes)
DNG_MATRIX_A = 0x02A1951C         # 9 x (num, den) i32 pairs
DNG_MATRIX_D65 = 0x02A19564       # 9 x (num, den) i32 pairs

TONING_NAMES = ("off", "green", "yellow", "orange", "red", "magenta", "purple", "blue", "cyan")
# AdobeRGB-rotated toning chroma offsets observed from emulator routine 0x024DE628 (14-bit scale, 16384 = full range).
ADOBE_YCOF_14BIT = (
    (0, 0), (-146, -173), (-248, 11), (-232, 145), (-102, 184),
    (147, 174), (266, 124), (249, -10), (103, -183),
)


def _slider_rules(profile: int) -> dict[str, str | int]:
    if profile == 6:  # reversal-film locks every slider at 0
        return {name: 0 for name in emulator.SLIDERS}
    return {
        "saturation": 0 if profile == 10 else "slider",
        "hue": 0 if profile in (5, 7, 10) else "slider",
        "key": "slider",
        "contrast": "slider",
        "highlight": "slider",
        "shadow": "slider",
    }


def export(decoded: Path) -> dict:
    data = emulator.load_decoded(decoded)
    tuning = emulator.StillTuning(data)
    factory = tuning.factory_records()

    def rom(addr: int, count: int, fmt: str) -> list[int]:
        return emulator.read_rom(data, addr, count, fmt)

    def named(store: dict, values: list[int], prefix: str) -> str:
        for key, existing in store.items():
            if existing == values:
                return key
        key = f"{prefix}{len(store)}"
        store[key] = values
        return key

    matrices: dict[str, list[int]] = {}
    saturation_sets: dict[str, list[str]] = {}
    hue_sets: dict[str, list[list[int]]] = {}
    modes: dict[str, dict] = {}

    for mode, number in emulator.MODES.items():
        desc_idx = emulator.PROFILE_TO_DESC[number]
        ptrs = tuning.descriptor_pointers(desc_idx)
        sat_ptrs = tuning.read_mem(ptrs["sat_set"], 9, "I")
        hue_ptrs = tuning.read_mem(ptrs["hue_set"], 9, "I")
        sat_names = [named(matrices, rom(ptr, 9, "h"), "m") for ptr in sat_ptrs]
        hue_mats = [rom(ptr, 9, "h") for ptr in hue_ptrs]
        res = tuning.make(number)
        gamma_kind = "reversal" if number == 6 else "per-channel" if number == 9 else "regular"
        rec = factory[mode]
        rules = _slider_rules(number)
        modes[mode] = {
            "number": number,
            "descriptor_index": desc_idx,
            "common_matrix": named(matrices, rom(ptrs["common"], 9, "h"), "m"),
            "mode_matrix": named(matrices, rom(ptrs["mode"], 9, "h"), "m"),
            "saturation_matrices": named(saturation_sets, sat_names, "s"),
            "hue_matrices": named(hue_sets, hue_mats, "h"),
            "sliders": rules,
            "gamma": gamma_kind,
            "chroma_fixed": number == 10,
            "toning": number in (5, 7),
            "factory_settings": {
                **{k: (rec[k] if rules[k] == "slider" else None) for k in emulator.SLIDERS},
                "sharpness": rec["sharpness"],
                "sharpness_kind": rec["sharpness_kind"],
                "toning": rec["toning"],
            },
            "default_registers": {"cc0": res.cc0, "yc": res.yc},
        }

    fam_rows = tuning.read_mem(CURVE_FAMILIES, 3, "I")
    families = [[rom(ptr, 256, "H") for ptr in tuning.read_mem(row, 5, "I")] for row in fam_rows]
    rev_ptrs = tuning.read_mem(REVERSAL_CURVES, 7, "I")
    reversal_curves = [rom(ptr, 256, "H") for ptr in rev_ptrs]

    toning_raw = rom(TONING_CB_CR_SRGB, 18, "h")
    srgb_14bit = [[toning_raw[i], toning_raw[9 + i]] for i in range(9)]
    # 10-bit scale (1024 = full chroma range) for shared CameraColour compatibility.
    srgb_offsets = [[cb / 16 if cb % 16 else cb // 16, cr / 16 if cr % 16 else cr // 16] for cb, cr in srgb_14bit]
    adobe_offsets = [[cb / 16.0, cr / 16.0] for cb, cr in ADOBE_YCOF_14BIT]

    csy = rom(CSY_ROM, 18, "i")
    # Equivalent 10-bit CSY parameters (slopes at 128-unit 10-bit scale = rom_slope * 8 / 16384):
    # Borders [1024, 4096, 8192, 12288, 14336] -> segment breakpoints where slope is nonzero: (64, 768, 896).
    csp_10bit = {
        "control": [1],
        "offset": [csy[7] // 16, csy[8] // 16, csy[9] // 16, csy[11] // 16],
        "gain": [csy[13] // 2048, csy[14] // 2048, csy[16] // 2048, csy[17] // 2048],
        "border": [csy[1] // 16, csy[4] // 16, csy[5] // 16],
    }

    return {
        "scope": "Colour tables read from PENTAX K-3 II firmware 1.12 (decoded.bin). Values as stored; see tools/k3ii_color_engine.py.",
        "decoded_sha256": emulator.DECODED_SHA256,
        "firmware": {
            "model": "PENTAX K-3 II",
            "version": "1.12",
            "firmware_sha256": "a33485f351019960192891ef69ddc5d4904ef9e298671d9d9955679e4c901a9a",
            "decoded_sha256": emulator.DECODED_SHA256,
        },
        "fixed_point": {
            "matrices": "signed 16 bit, 1.0 = 8192 (Q13)",
            "hue_right_matrix": "signed 16 bit, 1.0 = 4096 (Q12)",
            "gamma_curves": "unsigned 16 bit, 256 points, input step 16 of 4096",
            "cc0_register": "signed 12 bit, 1.0 = 256 (Q8)",
            "yc_register": "signed 13 bit, 1.0 = 4096 (Q12)",
            "ycof_14bit": "signed 14 bit, 16384 = full chroma range",
        },
        "matrices": matrices,
        "saturation_matrix_sets": saturation_sets,
        "hue_matrix_sets": hue_sets,
        "hue_right_matrix": rom(HUE_RIGHT_MATRIX, 9, "h"),
        "color_space_matrix": rom(COLOR_SPACE_MATRIX, 9, "h"),
        "gamma": {
            "key_table": rom(KEY_TABLE, 9, "i"),
            "families": families,
            "transition_weights": rom(TRANSITION_WEIGHTS, 97, "H"),
            "normaliser": rom(CURVE_NORMALISER, 1, "H")[0],
            "reversal_bounds": rom(REVERSAL_BOUNDS, 7, "I"),
            "reversal_curves": reversal_curves,
        },
        "chroma_suppress": {
            **csp_10bit,
            "raw_14bit": {
                "control": csy[0],
                "borders": csy[1:6],
                "offsets": csy[6:12],
                "slopes": csy[12:18],
            },
        },
        "dng_color_matrix_tables": {
            "illuminant_a": rom(DNG_MATRIX_A, 18, "i"),
            "d65": rom(DNG_MATRIX_D65, 18, "i"),
        },
        "toning": {
            "names": list(TONING_NAMES),
            "chroma_offsets": {"srgb": srgb_offsets, "adobergb": adobe_offsets},
            "raw_14bit": {"srgb": srgb_14bit, "adobergb": [list(pair) for pair in ADOBE_YCOF_14BIT]},
        },
        "modes": modes,
    }


def _write_new(path: Path, text: str) -> None:
    if path.exists():
        raise FileExistsError(f"{path} already exists")
    tmp = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as handle:
            tmp = Path(handle.name)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    try:
        result = export(args.decoded)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"Export failed: {error}\n")
    text = json.dumps(result, separators=(",", ":"), sort_keys=True) + "\n"
    if args.output:
        _write_new(args.output, text)
    status = {"modes": len(result["modes"]), "matrices": len(result["matrices"])}
    if args.compare:
        status["matches_published"] = json.loads(args.compare.read_text(encoding="utf-8")) == json.loads(text)
    print(json.dumps(status))
    if args.compare and not status["matches_published"]:
        parser.exit(1, "Tables differ from the published file.\n")


if __name__ == "__main__":
    main()
