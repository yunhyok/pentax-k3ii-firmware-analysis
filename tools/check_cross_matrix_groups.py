"""Conditional K-3 II 1.12 matrix comparison from published records only.

SPDX-License-Identifier: GPL-2.0-only
Use the selector model for record identity and the recorded per-counter RGBY
digests for the grouping. No assumption about which fields feed the sliders.
"""

import argparse
from collections import Counter, defaultdict
from itertools import combinations, product
import json
from pathlib import Path

from check_cross_selection import choose
from k3ii_color_engine import Engine

DATA = Path(__file__).resolve().parents[1] / "analysis"
SOURCE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
INDICES = range(9)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fixed_modes(weights, remaining):
    """Each fixed record contributes its entire visit count to one mode."""
    require(all(n >= 0 for n in remaining.values()), "negative residual")
    candidates = [m for m, n in remaining.items() if n]
    solutions = []
    for assignment in product(candidates, repeat=len(weights)):
        total = Counter()
        for mode, count in zip(assignment, weights.values()):
            total[mode] += count
        if total == remaining:
            solutions.append(dict(zip(weights, assignment)))
    require(len(solutions) == 1, "expected a unique fixed-mode assignment")
    return solutions[0], len(candidates) ** len(weights)


def partition(record):
    hashes = record["rgby_sha256_by_counter"]
    require(len(hashes) == record["counter_bytes"] == 256, "counter count")
    remaining = Counter({int(m): n for m, n in record["mode_counts"].items()})
    visits, fixed = Counter(), Counter()
    first, digest = {}, {}
    for i, fingerprint in enumerate(hashes):
        off, row = identity = choose(i)
        visits[hex(off)] += 1
        if row is None:
            fixed[off] += 1
        else:
            remaining[row[0]] -= 1
        first.setdefault(identity, i)
        require(digest.setdefault(identity, fingerprint) == fingerprint, "unstable record")
    require(visits == record["record_counts"], "record counts")
    modes, trials = fixed_modes(fixed, remaining)
    groups = defaultdict(list)
    for (off, row), i in first.items():
        mode = modes[off] if row is None else row[0]
        groups[hashes[i]].append((i, mode))
    require(len(first) == record["distinct_settings"], "settings")
    require(len(groups) == record["distinct_rgby"], "RGBY")
    return list(groups.values()), {
        "fixed_records": len(fixed), "fixed_visits": sum(fixed.values()),
        "fixed_mode_trials": trials, "solutions": 1,
        "settings": len(first), "rgby_groups": len(groups),
        "shared_group_sizes": {str(k): n for k, n in sorted(
            Counter(len(g) for g in groups.values() if len(g) > 1).items())},
    }


def multiply(a, b):
    """Round the Q13 dot product and retain the signed low 16 bits."""
    cells = []
    for i, j in product(range(3), repeat=2):
        dot = sum(x * y for x, y in zip(a[3*i:3*i+3], b[j::3]))
        value = (dot + 4096) // 8192
        cells.append((value + 32768) % 65536 - 32768)
    return cells


def cc0(tables, entry, index, adobe):
    """Independent evaluation at a table index, before any menu restrictions."""
    matrices = tables["matrices"]
    keys = tables["saturation_matrix_sets"][entry["saturation_matrices"]]
    stage = multiply(matrices[keys[index]], matrices[entry["mode_matrix"]])
    if adobe:
        stage = multiply(tables["color_space_matrix"], stage)
    raw = multiply(stage, matrices[entry["common_matrix"]])
    scaled = [(abs(x) // 32) * (-1 if x < 0 else 1) for x in raw]
    for row in range(3):
        scaled[4*row] += 256 - sum(scaled[3*row:3*row+3])
    return tuple(max(-2048, min(2047, x)) for x in scaled)


def survey(engine, groups, adobe):
    bank = {}
    for name, entry in engine.modes.items():
        mode = entry["number"]
        if mode not in range(10):
            continue
        bank[mode] = [cc0(engine.tables, entry, i, adobe) for i in INDICES]
        for i in INDICES:
            slider = i - 4
            expected = engine.cc0(name, slider, adobe_rgb=adobe)
            require(tuple(expected) == bank[mode][4 if mode == 6 else i], "engine disagreement")
        if not adobe:
            require(bank[mode][4] == tuple(entry["default_registers"]["cc0"]), "neutral CC0")
    require(set(bank) == set(range(10)), "missing mode")
    overlap = [[a, b] for a, b in combinations(range(10), 2)
               if set(bank[a]).intersection(bank[b])]
    pairs, split, reversal = 0, 0, 0
    minimum = maximum = 0
    example = None
    for group in groups:
        if all(mode == 6 for _, mode in group):
            # Reversal Film may use a fixed neutral index or allow free choice.
            require(len(set(bank[6])) >= len(group), "insufficient distinct indices")
            minimum += 1
            maximum += len(group)
        else:
            require(all(mode != 6 for _, mode in group), "mixed Reversal group")
            minimum += len(group)
            maximum += len(group)
        for (i, a), (j, b) in combinations(group, 2):
            pairs += 1
            trials = list(product(bank[a], bank[b]))
            equal = sum(left == right for left, right in trials)
            if a == b == 6:
                require(equal == 9, "Reversal CC0 collision")
                reversal += 1
            else:
                require(equal == 0, "overlapping CC0 outside Reversal Film")
                split += 1
            if (i, j) == (3, 64):
                example = {"counters": [i, j], "modes": [a, b],
                           "min_unequal_cells": min(sum(x != y for x, y in zip(left, right))
                                                   for left, right in trials)}
    require(example is not None, "missing counterexample")
    return {
        "mode_index_cases": sum(map(len, bank.values())),
        "overlapping_mode_pairs": overlap,
        "same_rgby_pairs": pairs, "index_comparisons": pairs * 81,
        "disjoint_cc0_pairs": split, "reversal_pairs": reversal,
        "distinct_rgby_cc0_free_indices": {"min": minimum, "max": maximum},
        "distinct_rgby_cc0_neutral_reversal": minimum,
        "example": example,
    }


def analyze():
    def read(name):
        return json.loads((DATA / name).read_text(encoding="utf-8"))

    selection, tone = read("cross-selection.json"), read("cross-tone-groups.json")
    engine = Engine.load()
    require(selection["decoded_sha256"] == tone["decoded_sha256"] ==
            engine.tables["decoded_sha256"] == SOURCE, "source identity")
    require(selection["rgby_sha256"] == tone["selection_sha256"], "selection identity")
    groups, counts = partition(selection)
    return {
        "scope": "Published RGBY hashes and model only. Assumes selected-mode CC0 tables. "
                 "No observed matrix dispatch, pixel, JPEG or hardware result.",
        "selection_sha256": tone["selection_sha256"], "partition": counts,
        "srgb": survey(engine, groups, False),
        "adobe_rgb": survey(engine, groups, True),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
