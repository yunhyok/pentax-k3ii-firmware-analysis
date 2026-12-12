"""Test additional K-3 II CC0 observations at inputs 12 and 92.

SPDX-License-Identifier: GPL-2.0-only
Published records and integer models only. No firmware execution or camera I/O.
"""

import argparse
from collections import Counter, defaultdict
from functools import reduce
from hashlib import sha256
from itertools import product
import json
from operator import or_
from pathlib import Path
from struct import pack

from check_cross_cc0_drift import collisions
from check_cross_cc0_gain import MULT, gain_masks, intervals
from check_cross_cc0_limits import identify
from check_cross_cc0_pairs import FACTORS, SPACES, first
from check_cross_matrix_groups import DATA, SOURCE, partition, require
from check_cross_mode9 import Engine, cc0, products

INPUTS = (34, 158, 12, 92)
DESCS = (8, 4, 2, 1)


def controls(selection, desc):
    groups, _ = partition(selection)
    group, = [dict(g) for g in groups if 34 in dict(g)]
    require(set(group) == set(INPUTS), "RGBY group changed")
    modes = [group[c] for c in INPUTS]
    require(tuple(desc[m] for m in modes) == DESCS and desc[9] == 0, "descriptor mapping")
    return {"inputs": list(INPUTS), "modes": modes, "selected": list(DESCS),
            "initial": [desc[9]] * len(INPUTS), "rgby_sha256": selection["rgby_sha256_by_counter"][34]}


def explain(bank, observations, selectors=None):
    """Return inclusive gain intervals for each hypothesis and color space.

    Map input numbers to matrices, optionally fixing some selector classes.
    Only positive factors are included. Empty results can reject both hypotheses.
    """
    selectors = {} if selectors is None else selectors
    require({34, 158} <= observations.keys() <= set(INPUTS) and selectors.keys() <= observations.keys(),
            "expected CC0 for 34 and 158, optionally 12 and/or 92")
    require(all(type(v) is int and v in range(len(MULT)) for v in selectors.values()),
            "selector classes must be 0..4")
    result = {}
    for name, ds in (("selected", DESCS), ("initial", (0,) * 4)):
        result[name] = {}
        for ad, space in enumerate(SPACES):
            gains = -1
            for c, matrix in observations.items():
                d = ds[INPUTS.index(c)]
                subset = {k: v for k, v in bank.items() if k[0] == d and k[2] == ad}
                masks = gain_masks(sorted({f for f, _ in identify(subset, matrix) if f}))
                gains &= masks.get(selectors[c], 0) if c in selectors else reduce(or_, masks.values(), 0)
            result[name][space] = intervals(gains)
    return result


def digest(rows):
    """Signed lexicographic order, then little-endian signed halfwords."""
    return sha256(b"".join(pack("<9h", *m) for row in sorted(rows) for m in row)).hexdigest()


def extend(before, shared):
    """Append one observation. Keep selector-specific gains only for surviving matrices."""
    after, detail = {}, {}
    for m, (fs, gs) in shared.items():
        a, b = gain_masks(fs), gain_masks(gs)
        x, y = reduce(or_, a.values(), 0), reduce(or_, b.values(), 0)
        for seq, (g, h) in before.items():
            if (u := g & x) and (v := h & y):
                after[seq + (m,)] = u, v
                detail[m] = a, b
    return after, detail


def join(left, right):
    """Classify every pair of triples with identical first two observations."""
    by_pair = defaultdict(list)
    for seq, gains in right.items():
        by_pair[seq[:2]].append((seq[2], gains))
    counts = Counter()
    joint = {}
    for seq, (g, h) in left.items():
        for m, (x, y) in by_pair[seq[:2]]:
            u, v = g & x, h & y
            if u and v:
                joint[seq + (m,)] = u, v
            counts[bool(u), bool(v)] += 1
    return joint, {"candidates": sum(counts.values()), "both": counts[True, True],
                   "selected_only": counts[True, False], "initial_only": counts[False, True],
                   "neither": counts[False, False]}


def aligned(seq, gains, detail, positions):
    """Constrain each specified selector across hypotheses, keeping each side's gain."""
    g, h = gains
    if not positions:
        return g, h, {}
    j = positions[0]
    left, right = detail[j][seq[j]]
    for s in sorted(left.keys() & right.keys()):
        if (a := g & left[s]) and (b := h & right[s]):
            match = aligned(seq, (a, b), detail, positions[1:])
            if match:
                x, y, selected = match
                return x, y, {j: s, **selected}


def summary(inputs, rows, detail):
    def count(positions):
        return sum(aligned(seq, gains, detail, positions) is not None for seq, gains in rows.items())

    n = Counter(seq[:2] for seq in rows)
    interior = Counter(sum(-2048 < x < 2047 for m in seq for x in m) for seq in rows)
    tests = [(0,)] + [(j,) for j in range(2, len(inputs))] + [(0, j) for j in range(2, len(inputs))]
    return {
        "inputs": list(inputs), "extendible_pairs": len(n), "tuples": len(rows),
        "extensions_per_pair": [min(n.values()), max(n.values())],
        "same_gain": sum(bool(g & h) for g, h in rows.values()),
        "same_selectors": {",".join(str(inputs[j]) for j in js): count(js)
                           for js in tests},
        "interior_coefficients": {str(k): v for k, v in sorted(interior.items())},
        "sorted_tuples_le_i16_sha256": digest(rows),
    }


def example(bank, seq, g, h, fixed):
    out = {"inputs": list(INPUTS[:len(seq)]), "cc0": [list(m) for m in seq]}
    for name, ds, mask in (("selected", DESCS, g), ("initial", (0,) * 4, h)):
        gain = first(mask)
        selectors, indices, factors = [], [], []
        for j, m in enumerate(seq):
            options = [fixed[j]] if j in fixed else range(len(MULT))
            s, i, f = next((s, i, f) for s in options if (f := gain * MULT[s] // 256)
                           for i in range(9) if cc0(bank[ds[j], i, True], f) == m)
            selectors.append(s)
            indices.append(i)
            factors.append(f)
        out[name] = {"gain": gain, "selectors": selectors, "factors": factors, "indices": indices}
    return out


def contrast(bank, left, right, joint):
    """Find a shared-gain witness and a one-coefficient change ruling out selected."""
    for seq, (g, h) in sorted(joint.items()):
        if not g & h or len(set(seq)) != 4:
            continue
        m = seq[-1]
        for j, x in enumerate(m):
            if x not in (-2048, 2047):
                continue
            changed = m[:j] + (-1 - x,) + m[j + 1:]
            other = right.get(seq[:2] + (changed,))
            if not other:
                continue
            a, b = left[seq[:3]]
            u, v = other
            if not a & u and b & v:
                yield {
                    "both": example(bank, seq, g & h, g & h, {}),
                    "initial_only": {
                        "input": 92, "coefficient_one_based": j + 1, "new_value": changed[j],
                        "gains_with_12": {"selected": intervals(a), "initial": intervals(b)},
                        "gains_with_changed_92": {"selected": intervals(u), "initial": intervals(v)},
                        "gains_together": {"selected": intervals(a & u), "initial": intervals(b & v)},
                    },
                }


def compare(bank, pairs, base_detail, extra12, extra92):
    left, d12 = extend(pairs, extra12)
    right, d92 = extend(pairs, extra92)
    joint, counts = join(left, right)
    left_detail = base_detail + [d12]
    groups = [(INPUTS[:3], left, left_detail),
              (INPUTS[:2] + (92,), right, base_detail + [d92]),
              (INPUTS, joint, base_detail + [d12, d92])]
    summaries = [summary(*args) for args in groups]
    contrast_case, = contrast(bank, left, right, joint)
    triple, = [t for t, gains in left.items() if aligned(t, gains, left_detail, (0, 2))]
    match = aligned(triple, left[triple], left_detail, (0, 2))
    return {"extensions": summaries, "combining_triples": counts,
            "change_one_coefficient": contrast_case,
            "same_selectors_34_12": example(bank, triple, *match)}


def analyze():
    def read(name):
        return json.loads((DATA / name).read_text(encoding="utf-8"))

    engine = Engine.load()
    bank, desc = products(engine)
    selection, gain, isp = (read(name) for name in
                            ("cross-selection.json", "cross-cc0-gain.json", "isp-paths.json"))
    require(all(r["decoded_sha256"] == SOURCE for r in (engine.tables, selection, gain, isp))
            and selection["rgby_sha256"] == gain["selection_sha256"], "source identity")
    rule = isp["CC0_coefficient_math"]["factor"]
    require(tuple(rule["multipliers"]) == MULT and rule["fallback_multiplier"] == MULT[2]
            and rule["divisor"] == 256, "factor rule")
    config = controls(selection, desc)
    results, counts = None, []
    for ad, other, (a, b, c, d) in collisions(bank, FACTORS, DESCS):
        before, first_detail = extend({(): (-1, -1)}, a)
        pairs, second_detail = extend(before, b)
        counts.append(len(pairs))
        row = gain["by_space"][2 * ad + other]
        require([row["selected"], row["initial"]] == [SPACES[ad], SPACES[other]]
                and len(pairs) == row["matrix_pairs"]["positive"], "baseline overlap")
        if not pairs:
            continue
        require(ad == other == 1 and digest(pairs) == gain["positive"]["sorted_pairs_le_i16_sha256"],
                "baseline pairs or spaces changed")
        results = compare(bank, pairs, [first_detail, second_detail], c, d)
    require(results is not None, "missing positive overlaps")
    return {
        "scope": "Public model only. Positive factors floor(gain * multiplier / 256). One u16 gain "
                 "and color space per hypothesis. Selector classes 0..4 and saturation indices 0..8 "
                 "independent per input and hypothesis. Selector 2 includes the fallback multiplier. "
                 "Count distinct ordered CC0 tuples, not settings or frequencies. Same gain and each "
                 "same-selector constraint applied separately across hypotheses. Combining triples "
                 "starts with two ambiguous triples sharing the same ordered pair. No measured "
                 "reachability, table dispatch, pixels or JPEG.",
        "decoded_sha256": SOURCE, "selection_sha256": selection["rgby_sha256"], "controls": config,
        "pair_spaces": [list(x) for x in product(SPACES, repeat=2)], "pair_counts": counts,
        "sorted_pairs_le_i16_sha256": gain["positive"]["sorted_pairs_le_i16_sha256"],
        "overlap_space": SPACES[1], **results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
