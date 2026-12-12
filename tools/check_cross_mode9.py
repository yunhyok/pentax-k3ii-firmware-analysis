"""Recover K-3 II CC0 table candidates from the public integer models.

SPDX-License-Identifier: GPL-2.0-only
Test whether a selected table can be distinguished from the initial mode 9
table without knowing the gain, multiplier, saturation index or color space.
No firmware, real dispatch observations or pixel data required.
"""

import argparse
from collections import defaultdict
from itertools import combinations
import json
from pathlib import Path
from random import Random

from check_cross_matrix_groups import DATA, SOURCE, multiply, partition, require
from check_cross_selection import choose
from k3ii_color_engine import Engine


def products(engine):
    """Group unscaled CC0 products by (descriptor index, saturation, space)."""
    t = engine.tables
    matrices = t["matrices"]
    bank = {}
    descriptors = {}
    for name, entry in engine.modes.items():
        mode = entry["number"]
        if mode not in range(10):
            continue
        desc = descriptors[mode] = entry["descriptor_index"]
        keys = t["saturation_matrix_sets"][entry["saturation_matrices"]]
        for i, key in enumerate(keys):
            first = multiply(matrices[key], matrices[entry["mode_matrix"]])
            for adobe in (False, True):
                stage = multiply(t["color_space_matrix"], first) if adobe else first
                raw = tuple(multiply(stage, matrices[entry["common_matrix"]]))
                require(bank.setdefault((desc, i, adobe), raw) == raw, "shared table mismatch")
                if mode != 6 or i == 4:
                    require(cc0(raw, 128) == tuple(engine.cc0(name, i - 4, adobe)), "engine mismatch")
    require(set(descriptors) == set(range(10)) and len(set(descriptors.values())) == 9
            and descriptors[0] == descriptors[9] == 0 and len(bank) == 162, "candidate coverage")
    return bank, descriptors


def cc0(raw, factor):
    """Use the ISP scaling rule, with signed halfword wrap before clipping."""
    out = []
    for start in (0, 3, 6):
        row = [(abs(x) * factor // 4096) * (-1 if x < 0 else 1) for x in raw[start:start+3]]
        row[start // 3] += 2 * factor - sum(row)
        for x in row:
            signed = (x + 32768) % 65536 - 32768
            out.append(min(2047, max(-2048, signed)))
    return tuple(out)


def factors(matrix):
    """Return both possible u16 factors, () for inconsistent rows, None if inconclusive."""
    require(len(matrix) == 9 and all(type(x) is int and -2048 <= x <= 2047 for x in matrix),
            "expected nine signed 12-bit coefficients")
    rows = (matrix[i:i+3] for i in (0, 3, 6))
    sums = {sum(row) % 65536 for row in rows if all(-2048 < x < 2047 for x in row)}
    if not sums:
        return None
    if len(sums) != 1 or next(iter(sums)) % 2:
        return ()
    small = sums.pop() // 2
    return small, small + 32768


def lookup(bank, options):
    matches = defaultdict(list)
    for f in options:
        for key, raw in bank.items():
            matches[cc0(raw, f)].append((f, key))
    return matches


def identify(bank, matrix):
    """Return every (factor, table key) match, or None if every row touches a rail."""
    options = factors(matrix)
    if options is None:
        return None
    return lookup(bank, options).get(tuple(matrix), [])


def sweep(bank):
    """Check the full bank and the Desc[0] subset up to their first unusable row sums."""
    last_collision = {}
    limit = {}
    for f in range(32768):
        options = (f, f + 32768)
        predictions = lookup(bank, options)
        for matrix, hits in predictions.items():
            if hits[0][0] != f:
                continue
            shared = any(g == f and key[0] == 0 for g, key in hits)
            recovered = factors(matrix)
            if recovered is None:
                limit.setdefault("all", f)
                if shared:
                    limit.setdefault("shared", f)
                continue
            require(recovered == options, "unexpected row sum")
            if len(hits) > 1:
                if "all" not in limit:
                    last_collision["all"] = f
                if shared:
                    last_collision["shared"] = f
                    if any(key[0] != 0 for _, key in hits):
                        last_collision["table_only"] = f
        if "shared" in limit:
            break
    return {
        "table_space_index_cases": len(bank),
        "all_unique": [last_collision["all"] + 1, limit["all"] - 1],
        "shared_unique": [last_collision["shared"] + 1, limit["shared"] - 1],
        "shared_table_only": [last_collision["table_only"] + 1, limit["shared"] - 1],
        "first_without_interior_row": limit,
    }


def replay_numeric(tables, rules, cases):
    """Recreate the seeded synthetic inputs from verify_isp_numeric.py."""
    rng = Random(0x0312)
    for _ in range(4096):
        rng.randrange(256)  # register fill before generating any matrices

    def draw():
        return [rng.randrange(-32768, 32768) for _ in range(9)]

    config = rules["factor"]
    multipliers = config["multipliers"]
    interior = 0
    require(len(cases) == 10, "synthetic case count")
    for i, case in enumerate(cases):
        # Cases 0..5 use identities on the left and right.
        raw = draw() if i < 6 else multiply(draw(), draw())
        if i % 2:
            raw = multiply(tables["color_space_matrix"], raw)
        if i >= 6:
            raw = multiply(raw, draw())
        draw()  # independent CC1 fixture
        selector = case["factor_selector"]
        mult = multipliers[selector] if selector < len(multipliers) else config["fallback_multiplier"]
        f = case["gain_input"] * mult // config["divisor"]
        actual = tuple(case["CC0_coefficients"])
        require(cc0(raw, f) == actual, f"synthetic CC0 case {i}")
        options = factors(actual)
        if options is not None:
            require(f in options, "synthetic factor")
            interior += 1
    return {"matched": len(cases), "with_interior_row": interior}


def controls(selection, descriptors):
    """Compare two conditional rules: keep Desc[0], or follow the chosen mode."""
    groups, counts = partition(selection)
    initial = descriptors[9]
    distinct = sum(descriptors[m] != initial for group in groups for _, m in group)
    visits = sum(n for m, n in selection["mode_counts"].items() if descriptors[int(m)] != initial)
    rows = {i: row for i in range(256) if (row := choose(i)[1])}
    matches = [[a, b] for a, b in combinations(rows, 2)
               if 9 in (rows[a][0], rows[b][0]) and descriptors[rows[a][0]] != descriptors[rows[b][0]]
               and rows[a][1:6] == rows[b][1:6]]
    require(matches == [[23, 153]], "matched adjustments")
    hashes = selection["rgby_sha256_by_counter"]
    require(hashes[23] != hashes[153] and rows[23][6:] != rows[153][6:], "different RGB order")
    require(hashes[72] == hashes[171] and (rows[72][0], rows[171][0]) == (9, 8), "RGBY control")
    return {
        "counter_bytes": selection["counter_bytes"], "different_table_counters": visits,
        "settings": counts["settings"], "different_table_settings": distinct,
        "generated": len(rows), "same_five_adjustments": matches,
        "same_rgby_example": [72, 171],
    }


def analyze():
    def read(name):
        return json.loads((DATA / name).read_text(encoding="utf-8"))

    engine = Engine.load()
    selection, tone = read("cross-selection.json"), read("cross-tone-groups.json")
    isp, numeric = read("isp-paths.json"), read("isp-numeric.json")
    require(all(record["decoded_sha256"] == SOURCE for record in (engine.tables, selection, tone, isp, numeric)),
            "source identity")
    require(selection["rgby_sha256"] == tone["selection_sha256"], "selection identity")
    rules = isp["CC0_coefficient_math"]
    require(rules["clamp_bounds"] == [-2048, 2047] and rules["factor"]["divisor"] == 256,
            "ISP scaling")
    bank, desc = products(engine)
    check = replay_numeric(engine.tables, rules, numeric["matrix_cases"])
    return {
        "scope": "Public K-3 II models only. Both spaces, modes 0..9, all nine saturation "
                 "indices even for mode 6. Ranges require a strictly interior CC0 row. "
                 "No measured dispatch, firmware execution, pixel or JPEG comparison.",
        "decoded_sha256": SOURCE, "selection_sha256": selection["rgby_sha256"],
        "shared_descriptor_modes": sorted(m for m, d in desc.items() if d == 0),
        "synthetic_isp_cases": check, "factor_ranges": sweep(bank),
        "selection": controls(selection, desc),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
