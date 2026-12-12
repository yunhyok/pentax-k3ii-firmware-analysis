"""K-3 II 1.12 Cross Processing, published records and conditional models only.

SPDX-License-Identifier: GPL-2.0-only
Compare YC and YCOF and find a small experiment for the unknown mode 6 dispatch.
No image, firmware execution or reproduction of source tables in the report.
"""

import argparse
from collections import Counter
from itertools import combinations, product
import json
from math import comb
from pathlib import Path

from check_cross_matrix_groups import DATA, SOURCE, cc0, partition, require
from check_cross_selection import RECIPE_FIELDS, choose
from k3ii_color_engine import Engine

FIELDS = (0x08, 0x10, 0x14)
INDICES = range(9)
SPACES = ("srgb", "adobergb")


def yc(left, right):
    """Q13 times Q12, round ties upwards, retain signed halfword, saturate."""
    require(len(left) == len(right) == 9, "matrix size")
    result = []
    for row, col in product(range(3), repeat=2):
        dot = sum(x*y for x, y in zip(left[row*3:row*3+3], right[col::3]))
        rounded = (dot + 4096) // 8192
        signed = (rounded + 32768) % 65536 - 32768
        result.append(min(4095, max(-4096, signed)))
    return tuple(result)


def candidates(engine, space):
    """Use effective controls only. A locked mode has one candidate."""
    tables = engine.tables
    offsets = tables["toning"]["raw_14bit"][space]
    require(len(offsets) == 9 and offsets[0] == [0, 0], "toning baseline")
    bank = {}
    for name, entry in engine.modes.items():
        mode = entry["number"]
        if mode not in range(10):
            continue
        tone = mode in (5, 7)
        locked = mode == 6
        require(entry["toning"] == tone, "toning control")
        rows = tables["hue_matrix_sets"][entry["hue_matrices"]]
        matrices = [yc(left, tables["hue_right_matrix"]) for left in rows]
        require(len(matrices) == 9 and matrices[4] == tuple(entry["default_registers"]["yc"]),
                "neutral YC")
        choices = set()
        for i in INDICES:
            matrix = matrices[4 if locked or tone else i]
            offset = tuple(offsets[i if tone else 0])
            require(matrix == tuple(engine.yc(name, i - 4)), "YC disagreement")
            require(offset == tuple(16*x for x in engine.chroma_offset(name, i, space)),
                    "YCOF disagreement")
            choices.add((matrix, offset))
        require(len(choices) == (1 if locked else 9), "control collision")
        bank[mode] = choices
    require(set(bank) == set(range(10)), "mode coverage")
    require(all(bank[m] == bank[0] for m in (1, 2, 3, 4, 8, 9)), "hue candidates")
    require(bank[5] == bank[7] and bank[0] & bank[5] == bank[6], "neutral overlap")
    return bank


def compare(groups, bank):
    pairs = Counter()
    for group in groups:
        for (_, a), (_, b) in combinations(group, 2):
            left, right = bank[a], bank[b]
            equal = sum(x == y for x, y in product(left, right))
            if a == b == 6:
                kind = "locked"
            elif a in (5, 7) and b in (5, 7):
                kind = "toning_toning"
            elif a in (5, 7) or b in (5, 7):
                kind = "hue_toning"
            else:
                kind = "hue_hue"
            pairs[kind, len(left)*len(right), equal] += 1
    require(len(pairs) == 4, "unexpected pair classes")
    return {kind: {"pairs": n, "choices_per_pair": trials, "equal_per_pair": equal}
            for (kind, trials, equal), n in sorted(pairs.items())}


def probe(groups, engine):
    """Compare equality patterns, never assuming a particular index mapping."""
    entry = engine.modes["reversal-film"]
    tables = engine.tables
    hue = tables["hue_matrix_sets"][entry["hue_matrices"]]
    require(len({yc(m, tables["hue_right_matrix"]) for m in hue}) == 9,
            "unlocked YC collision")
    for adobe in (False, True):
        require(len({cc0(tables, entry, i, adobe) for i in INDICES}) == 9,
                "unlocked CC0 collision")

    values, pairs = {}, []
    for group in groups:
        if not any(m == 6 for _, m in group):
            continue
        require(all(m == 6 for _, m in group), "mixed mode 6 group")
        for counter, _ in group:
            _, row = choose(counter)
            require(row is not None and row[0] == 6, "generated mode 6 expected")
            values[counter] = {f: row[RECIPE_FIELDS.index(f)] for f in FIELDS}
            require(all(x in INDICES for x in values[counter].values()), "index range")
        pairs.extend(combinations(sorted(i for i, _ in group), 2))

    # Equality of two injective outputs is the intersection of their equalities.
    def matching(fields):
        return {(i, j) for i, j in pairs if all(values[i][f] == values[j][f] for f in fields)}

    singles = {f"+0x{f:02X}": matching([f]) for f in FIELDS}
    doubles = [matching(fs) for fs in combinations(FIELDS, 2)]
    require(not any(doubles), "two-field collision")
    models = {"fixed": set(pairs), **singles, "two_distinct_fields": set()}
    # Five signatures need at least three binary comparisons. Search all triples.
    plans = []
    for trial in combinations(sorted(pairs), 3):
        patterns = {name: "".join("1" if p in matches else "0" for p in trial)
                    for name, matches in models.items()}
        if len(set(patterns.values())) == len(models):
            inputs = sorted({i for pair in trial for i in pair})
            plans.append((len(inputs), inputs, trial, patterns))
    require(plans, "no separating triple")
    size, inputs, trial, patterns = min(plans)
    return {
        "settings": len(values), "pairs": len(pairs),
        "equal_pairs": {name: len(matches) for name, matches in models.items()},
        "triples_checked": comb(len(pairs), 3),
        "separating_triples": len(plans), "minimum_inputs": size,
        "minimum_plans": sum(n == size for n, *_ in plans),
        "counters": inputs, "comparisons": [list(p) for p in trial],
        "equal_bits": patterns,
    }


def analyze():
    def read(name):
        return json.loads((DATA / name).read_text(encoding="utf-8"))

    engine = Engine.load()
    record = read("cross-selection.json")
    previous = read("cross-matrix-groups.json")
    require(record["decoded_sha256"] == engine.tables["decoded_sha256"] == SOURCE,
            "source identity")
    require(record["rgby_sha256"] == previous["selection_sha256"], "selection identity")
    groups, counts = partition(record)
    require(counts == previous["partition"], "group summary")
    banks = [candidates(engine, space) for space in SPACES]
    results = [compare(groups, bank) for bank in banks]
    require(results[0] == results[1], "space-dependent pair counts")
    require(banks[0][5] & banks[1][5] == banks[0][6], "cross-space toning overlap")
    return {
        "scope": "Published model only. Effective menu candidates per color space. "
                 "Mode 6 probe assumes fixed or injective controls. No measured dispatch, pixels or JPEG.",
        "spaces": list(SPACES), "pairs_per_space": results[0],
        "shared_toning_choices_across_spaces": len(banks[0][5] & banks[1][5]),
        "mode6_probe": probe(groups, engine),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
