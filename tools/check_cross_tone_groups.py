"""Explain the K-3 II 1.12 Cross Processing tone equivalence classes.

SPDX-License-Identifier: GPL-2.0-only
Run a synthetic grid separately from the selector. Keep only counts and hashes.
"""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct

from check_cross_processing import (COORD, CTOR, PACK, SET_ACTIVE, SPLIT, TABLE_PTRS,
                                    require, split_gamma)
from check_cross_selection import ORDER, replay as replay_selection
from k3ii_color_engine import Engine


def tone_key(mode, key, contrast):
    """Prediction under the neutral gain and tone settings used here."""
    return None if mode == 6 else (key, contrast)


def grid():
    return product(range(10), range(5), range(-4, 5))


def common_curve(model, key):
    if key is None:
        return model.gamma("reversal-film")
    return model.gamma("natural", key=key[0], contrast=key[1])


def histogram(values):
    return {str(k): n for k, n in sorted(Counter(Counter(values).values()).items())}


def replay(decoded):
    import k3ii_tuning_emulator as fw

    e = fw.StillTuning(fw.load_decoded(decoded))
    vm, obj = e.vm, e.TONE_OBJ
    model = Engine.load()

    def put(addr, value):
        vm.mem_write(addr, struct.pack("<I", value))

    e._call(CTOR, COORD)
    vm.mem_write(0x4040BA5C, bytes([1]))
    vm.mem_write(0x4040FAD4, bytes([1]))
    e._call(SET_ACTIVE, COORD, 1)
    e.make(9)
    put(e.RECIPE + 0xC0, 1)
    record = COORD + 0x0C
    put(COORD + 0x14C, record)
    tables = [e.read_mem(p, 256, "H") for p in e.read_mem(TABLE_PTRS, 3, "I")]

    common, split, expanded = {}, {}, {}
    digest = sha256()
    cases = 0
    for mode, key, contrast in grid():
        put(e.RECIPE + 0x44, mode)
        put(e.RECIPE + 0x84, key + 4)
        put(e.RECIPE + 0x0C, contrast + 4)
        put(obj + 0x18A58, 0xFFFFFFFF)  # force a new common curve
        e._call(fw.CALC_TONE, obj)
        tag = tone_key(mode, key, contrast)
        curve = common_curve(model, tag)
        require(e.read_mem(obj + 8, 256, "H") == curve, f"common {mode}/{key}/{contrast}")
        common[tag] = struct.pack("<256H", *curve)
        digest.update(common[tag])
        for order in ORDER:
            vm.mem_write(record + 0x1D, bytes(order))
            e._call(SPLIT, obj)
            expected = split_gamma(curve, [tables[j] for j in order])
            actual = bytes(vm.mem_read(obj + 0x1820C, 2048))
            require(actual == struct.pack("<1024H", *sum(expected, [])), f"split {tag}/{order}")
            e._call(PACK, obj)
            packed = b"".join(bytes(vm.mem_read(obj + 0x1420C + 4096 * j, 2560)) for j in range(4))
            reference = b"".join(struct.pack("<1280H", *model.expand_gamma(c)) for c in expected)
            require(packed == reference, f"expand {tag}/{order}")
            group = (tag, order)
            require(split.setdefault(group, actual) == actual, "different split within a group")
            require(expanded.setdefault(group, packed) == packed, "different expansion within a group")
            digest.update(actual)
            digest.update(packed)
            cases += 1
    for outputs in (common, split, expanded):
        require(len(set(outputs.values())) == len(outputs), "two predicted groups merged")

    # Fresh VM. Re-run real selection and compare every point to the synthetic grid.
    selected = {}

    def check(row, curve, rgby):
        tag = tone_key(row[0], row[3] - 4, row[4] - 4)
        group = (tag, row[6:])
        require(common[tag] == struct.pack("<256H", *curve), "selected common curve")
        require(split[group] == struct.pack("<1024H", *rgby), "selected RGBY")
        require(selected.setdefault(row, group) == group, "inconsistent selection")

    published = Path(__file__).resolve().parents[1] / "analysis/cross-selection.json"
    baseline = replay_selection(decoded, observe_curves=check)
    require(baseline == json.loads(published.read_text(encoding="utf-8")), "selection changed")
    require(len(selected) == baseline["distinct_settings"], "incomplete selection")
    require(len(set(selected.values())) == baseline["distinct_rgby"], "class count")
    summary = {}
    for name, reversal in (("regular", False), ("reversal", True)):
        groups = [g for g in selected.values() if (g[0] is None) == reversal]
        summary[name] = {"settings": len(groups), "common": len({g[0] for g in groups}),
                         "rgby": len(set(groups)), "group_size_histogram": histogram(groups)}
    return {
        "decoded_sha256": fw.DECODED_SHA256,
        "selection_sha256": baseline["rgby_sha256"],
        "observed": {"counters": baseline["counter_bytes"], **summary},
        "grid": {"tone_cases": cases // len(ORDER), "split_cases": cases,
                 "distinct_common": len(common), "distinct_rgby": len(split),
                 "distinct_expanded": len(expanded), "common_values": cases // len(ORDER) * 256,
                 "rgby_values": cases * 1024, "expanded_values": cases * 5120,
                 "outputs_sha256": digest.hexdigest()},
        "scope": "Gain 0x2000, highlight correction off, highlight and shadow neutral. "
                 "Synthetic permutations are independent of selector reachability. "
                 "No matrix, pixel, JPEG or hardware equivalence claimed.",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = replay(args.decoded)
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
