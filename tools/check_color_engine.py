"""Compare the firmware-free K-3 II colour engine with Unicorn firmware execution.

SPDX-License-Identifier: GPL-2.0-only
Without `--decoded`, recomputes the engine hashes and compares them against
`analysis/k3ii-color-engine-checks.json`. With `--decoded`, executes the
original firmware routines in Unicorn across all Custom Images, sliders,
sRGB/AdobeRGB, and (with `--full`) all 6,561 Natural tone slider combinations.
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import random
import struct
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

sys.path.insert(0, str(Path(__file__).resolve().parent))

import k3ii_color_engine as engine_module  # noqa: E402

DECODED_SHA256 = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
MODES = {
    "natural": 0, "bright": 1, "portrait": 2, "landscape": 3, "vibrant": 4,
    "muted": 5, "reversal-film": 6, "bleach-bypass": 7, "radiant": 8,
    "cross-processing": 9, "monochrome": 10,
}
TONE = ("key", "contrast", "highlight", "shadow")
UNSUPPORTED = {"cross-processing"}


def cases_for(engine: engine_module.Engine, mode: str, number: int) -> list[dict]:
    cases = [{}] + [{name: value} for name in engine_module.SLIDERS for value in range(-4, 5) if value]
    cases.append({**engine.factory_settings(mode)})
    rng = random.Random(number)
    cases += [{name: rng.randint(-4, 4) for name in engine_module.SLIDERS} for _ in range(40)]
    return cases


def engine_result(engine: engine_module.Engine, mode: str, case: dict, adobe: bool) -> bytes:
    curve = engine.gamma(mode, **{name: case.get(name, 0) for name in TONE})
    expanded = engine.expand_gamma(curve)
    return struct.pack(
        "<9h9h256H1280H",
        *engine.cc0(mode, case.get("saturation", 0), adobe_rgb=adobe),
        *engine.yc(mode, case.get("hue", 0)),
        *curve,
        *expanded,
    )


def _emulated_result(tuning: emulator.StillTuning, number: int, case: dict, adobe: bool) -> bytes:
    out = tuning.make(number, adobe_rgb=adobe, **case)
    return struct.pack("<9h9h256H1280H", *out.cc0, *out.yc, *out.gamma, *out.gamma_expanded)


def survey(decoded: Path | None, full: bool = False) -> dict:
    engine = engine_module.Engine.load()
    record: dict = {
        "schema_version": 1,
        "decoded_sha256": DECODED_SHA256,
        "scope": "SHA-256 of K-3 II CC0, YC, 256-point gamma curves, and 1280-point expanded gamma curves.",
        "modes": {},
    }
    jobs, expected = [], []
    for mode, number in MODES.items():
        if mode in UNSUPPORTED:
            continue
        digest = hashlib.sha256()
        cases = cases_for(engine, mode, number)
        for adobe in (False, True):
            for case in cases:
                data = engine_result(engine, mode, case, adobe)
                digest.update(data)
                jobs.append((number, case, adobe))
                expected.append(data)
        record["modes"][mode] = {"cases": 2 * len(cases), "sha256": digest.hexdigest()}

    tone_jobs, tone_expected = [], []
    tone_digest = hashlib.sha256()
    for values in itertools.product(range(-4, 5), repeat=4):
        case = dict(zip(TONE, values))
        curve = engine.gamma("natural", **case)
        data = struct.pack("<256H1280H", *curve, *engine.expand_gamma(curve))
        tone_digest.update(data)
        tone_jobs.append(case)
        tone_expected.append(data)
    record["all_tone_settings_natural"] = {"curves": len(tone_jobs), "sha256": tone_digest.hexdigest()}

    if decoded is not None:
        import k3ii_tuning_emulator as emulator  # noqa: E402

        raw = emulator.load_decoded(decoded)
        tuning = emulator.StillTuning(raw)
        mismatches = 0
        for (number, case, adobe), want in zip(jobs, expected):
            if _emulated_result(tuning, number, case, adobe) != want:
                mismatches += 1
        checked = len(jobs)
        if full:
            for case, want in zip(tone_jobs, tone_expected):
                out = tuning.make(MODES["natural"], **case)
                got = struct.pack("<256H1280H", *out.gamma, *out.gamma_expanded)
                if got != want:
                    mismatches += 1
            checked += len(tone_jobs)
        record["emulator_comparison"] = {
            "cases": checked,
            "mismatches": mismatches,
            "all_tone_settings_included": full,
        }
    return record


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
    parser.add_argument("--decoded", type=Path, help="decoded K-3 II v1.12 image; omit to check published hashes only")
    parser.add_argument("--full", action="store_true", help="also emulate all 6,561 Natural tone slider combinations")
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = survey(args.decoded, args.full)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"Check failed: {error}\n")
    status: dict = {"modes": len(result["modes"])}
    if "emulator_comparison" in result:
        status.update(result["emulator_comparison"])
    if args.compare:
        published = json.loads(args.compare.read_text(encoding="utf-8"))
        status["hashes_match_published"] = (
            published["modes"] == result["modes"]
            and published["all_tone_settings_natural"] == result["all_tone_settings_natural"]
        )
    if args.output:
        _write_new(args.output, json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(status))
    if status.get("mismatches") or status.get("hashes_match_published") is False:
        parser.exit(1, "Engine and firmware reference differ.\n")


if __name__ == "__main__":
    main()
