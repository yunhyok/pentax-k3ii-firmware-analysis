"""Can K-3 II CC0 distinguish the selected and initial tables across RGBY groups?

SPDX-License-Identifier: GPL-2.0-only
Public integer models only. No firmware, pixel data or camera I/O.
"""

import argparse
from collections import defaultdict
from functools import reduce
import json
from operator import or_
from pathlib import Path

from check_cross_cc0_drift import collisions
from check_cross_cc0_gain import MULT, gain_masks, intervals
from check_cross_cc0_pairs import FACTORS, SPACES
from check_cross_matrix_groups import DATA, SOURCE, partition, require
from check_cross_mode9 import Engine, cc0, choose, products

# Four RGBY groups. The first four inputs retain the previous quartet's witness.
INPUTS = (34, 158, 12, 92, 27, 73, 121, 4, 22)


def controls(selection, desc):
    groups, stats = partition(selection)
    modes = {c: m for group in groups for c, m in group}
    selected = [desc[modes[c]] for c in INPUTS]
    require(len(selected) == len(set(selected)) == 9 and set(selected) == set(desc.values())
            and desc[9] == desc[0] == 0 and desc[6] == 9 and desc[4] == 4, "table coverage")
    rgby = [[c for c in INPUTS if c in dict(group)] for group in groups]
    rgby = sorted((g for g in rgby if g), key=lambda g: INPUTS.index(g[0]))
    require(rgby == [list(INPUTS[:4]), list(INPUTS[4:7]), [4], [22]], "RGBY groups")
    # Expand repeated fixed records through their representative counter.
    by_setting = {choose(c): m for c, m in modes.items()}
    counters = defaultdict(list)
    for c in range(selection["counter_bytes"]):
        counters[by_setting[choose(c)]].append(c)
    require({str(m): len(cs) for m, cs in counters.items()} == selection["mode_counts"],
            "counter assignment")
    require(modes[4] == 6 and modes[158] == 4 and
            all(not {4, 6} <= set(dict(group).values()) for group in groups), "mode pair")
    return {"counters": sum(map(len, counters.values())), "settings": stats["settings"],
            "rgby_groups": stats["rgby_groups"], "inputs": list(INPUTS), "rgby_groups_used": rgby,
            "modes": [modes[c] for c in INPUTS], "selected": selected,
            "mode6_counters": counters[6], "mode4_counters": counters[4]}


def pair_bounds(bank, factors=FACTORS):
    """Any equal-gain collision for all tables must also work for Desc[8] and [4]."""
    def possible(matches):
        common = 0
        for left, right in matches.values():
            common |= reduce(or_, gain_masks(left).values(), 0) & reduce(or_, gain_masks(right).values(), 0)
        return common

    rows = []
    least = None
    for ad, other, (muted, vibrant) in collisions(bank, factors):
        mask = possible(muted) & possible(vibrant)
        rows.append({"selected": SPACES[ad], "initial": SPACES[other], "same_gain": intervals(mask)})
        for matrix, (fs, gs) in vibrant.items():
            # Both lists are sorted. Their smallest elements minimize the larger factor.
            r = (max(fs[0], gs[0]), fs[0], gs[0], ad, other, matrix)
            if least is None or r < least:
                least = r
    require(least is not None, "missing Vibrant collision")
    peak, f, g, ad, other, matrix = least
    example = {"min_max_factor": peak, "cc0": list(matrix)}
    for side, d, space, factor in (("selected", 4, ad, f), ("initial", 0, other, g)):
        i = next(i for i in range(9) if cc0(bank[d, i, space], factor) == matrix)
        example[side] = {"space": SPACES[space], "factor": factor, "index": i}
    return rows, example


def neutral_overlaps(bank, factors=FACTORS):
    """All positive-factor matches of neutral Desc[9] against unrestricted Desc[0]."""
    index = defaultdict(list)
    for ad in range(2):
        for f in factors:
            index[cc0(bank[9, 4, ad], f)].append((ad, f))
    matches = defaultdict(list)
    for other in range(2):
        for i in range(9):
            for g in factors:
                matrix = cc0(bank[0, i, other], g)
                for ad, f in index.get(matrix, ()):
                    matches[ad, f, other, g, matrix].append(i)
    return [{"selected_space": SPACES[ad], "selected_factor": f, "initial_space": SPACES[other],
             "initial_factor": g, "initial_indices": indices, "cc0": list(matrix)}
            for (ad, f, other, g, matrix), indices in sorted(matches.items())]


def cover(bank, c, d, lo, hi, neutral=False, fixed=None):
    """Find constant settings on successive closed intervals, Adobe RGB on both sides."""
    def value(table, choice, gain):
        s, i = choice
        factor = gain * MULT[s] // 256
        return cc0(bank[table, i, True], factor) if factor else None

    def choices(table, gain, restrict):
        indices = (4,) if restrict else range(9)
        for s in range(len(MULT)):
            for i in indices:
                if (matrix := value(table, (s, i), gain)) is not None:
                    yield (s, i), matrix

    def candidates(gain):
        if fixed:
            yield fixed
            return
        initial = defaultdict(list)
        for b, matrix in choices(0, gain, False):
            initial[matrix].append(b)
        for a, matrix in choices(d, gain, neutral and d == 9):
            for b in initial.get(matrix, ()):
                yield a, b, matrix

    def stop(a, b, matrix):
        for g in range(lo, hi + 1):
            if value(d, a, g) != matrix or value(0, b, g) != matrix:
                return g - 1
        return hi

    rows = []
    while lo <= hi:
        end = lo - 1
        for a, b, matrix in candidates(lo):
            if (last := stop(a, b, matrix)) > end:
                end = last
                witness = {"input": c, "gains": [lo, end], "selected": list(a),
                           "initial": list(b), "cc0": list(matrix)}
            if end == hi:
                break
        require(end >= lo, f"uncovered input {c}, gain {lo}")
        rows.append(witness)
        lo = end + 1
    return rows


def analyze():
    def read(name):
        return json.loads((DATA / name).read_text(encoding="utf-8"))

    engine = Engine.load()
    bank, desc = products(engine)
    sel, prior, isp = (read(name) for name in
                       ("cross-selection.json", "cross-cc0-quartet.json", "isp-paths.json"))
    require(all(r["decoded_sha256"] == SOURCE for r in (engine.tables, sel, prior, isp))
            and sel["rgby_sha256"] == prior["selection_sha256"], "source identity")
    rule = isp["CC0_coefficient_math"]["factor"]
    require(tuple(rule["multipliers"]) == MULT and rule["fallback_multiplier"] == MULT[2]
            and rule["divisor"] == 256, "factor rule")
    config = controls(sel, desc)
    bounds, vibrant = pair_bounds(bank)
    require(not any(r["same_gain"] for r in bounds[:-1]), "unexpected color space")
    (lo, hi), = bounds[-1]["same_gain"]
    base = prior["change_one_coefficient"]["both"]
    require(base["inputs"] == list(INPUTS[:4]) and base["selected"]["gain"] == base["initial"]["gain"]
            == lo, "quartet reference")
    high, low = [], []
    for j, (c, d) in enumerate(zip(INPUTS, config["selected"])):
        fixed = None
        if c in base["inputs"]:
            fixed = tuple((base[k]["selectors"][j], base[k]["indices"][j])
                          for k in ("selected", "initial")) + (tuple(base["cc0"][j]),)
        high.extend(cover(bank, c, d, lo, hi, fixed=fixed))
        if d != 4:
            low.extend(cover(bank, c, d, 1, 1, neutral=True))

    neutral = neutral_overlaps(bank)
    require(neutral and all(r["selected_factor"] == r["initial_factor"] == 1 for r in neutral),
            "neutral overlap")
    gains = intervals(reduce(or_, gain_masks([1]).values()))
    require(gains == [[1, 7]] and max(MULT) == 256 and vibrant["min_max_factor"] > 7,
            "incompatible gain bounds")
    return {
        "scope": "Public model. One u16 gain and color space per hypothesis. Independent selector "
                 "classes 0..4 (2 includes fallback) and indices 0..8 per input and hypothesis. "
                 "Positive factors only. Witness rows use Adobe RGB, equal gains on both sides, "
                 "closed gain intervals and [selector, index] pairs. Repeat by selected descriptor. "
                 "Neutral restricts only the selected mode 6 index to 4. No measured dispatch, "
                 "reachability, pixels or JPEG.",
        "decoded_sha256": SOURCE, "selection_sha256": sel["rgby_sha256"], "controls": config,
        "free": {"universal_discriminator": None, "all_tables_same_gain": bounds,
                 "witnesses": high},
        "neutral": {"mode6_overlaps": neutral, "gains_per_side_for_factor_1": gains,
                    "mode4_first_overlap": vibrant, "required_and_sufficient_modes": [6, 4],
                    "example_inputs": [4, 158],
                    "counter_pairs": len(config["mode6_counters"]) * len(config["mode4_counters"]),
                    "without_mode6": "Reuse the free witnesses except input 4.",
                    "without_mode4": low},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
