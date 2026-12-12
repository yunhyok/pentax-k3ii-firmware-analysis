"""How much can CC0 factors differ between K-3 II inputs 34 and 158?

SPDX-License-Identifier: GPL-2.0-only
Compare the public integer models. No firmware execution or device I/O.
"""

import argparse
from array import array
from bisect import bisect_left, bisect_right
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
from struct import Struct

from check_cross_cc0_limits import identify
from check_cross_cc0_pairs import FACTORS, SPACES, controls, predictions
from check_cross_matrix_groups import DATA, SOURCE, require
from check_cross_mode9 import Engine, cc0, products

UNPACK = Struct("<9h").unpack


def nearest(a, b):
    """Smallest (gap, first, second) between two nonempty sorted factor lists."""
    if len(a) > len(b):
        # Keep the original tie-break order even when searching in reverse.
        return min((abs(x - y), x, y) for y in b for x in neighbors(a, y))
    return min((abs(x - y), x, y) for x in a for y in neighbors(b, x))


def neighbors(values, target):
    j = bisect_left(values, target)
    return values[max(j - 1, 0):j + 1]


def explain_drift(bank, matrix34, matrix158):
    """Least drift required by each hypothesis in each space, or None if impossible."""
    def factors(d, ad, matrix):
        subset = {k: v for k, v in bank.items() if k[0] == d and k[2] == ad}
        return sorted({f for f, _ in identify(subset, matrix) if f})

    result = {}
    for name, d, e in (("selected", 8, 4), ("initial", 0, 0)):
        result[name] = {}
        for ad, space in enumerate(SPACES):
            a, b = factors(d, ad, matrix34), factors(e, ad, matrix158)
            result[name][space] = nearest(a, b) if a and b else None
    return result


def collisions(bank, domain, descriptors=(8, 4)):
    """For each shared matrix, keep both preimages. Their product is exact."""
    require(domain and list(domain) == sorted(set(domain)) and
            all(type(f) is int and f in FACTORS for f in domain), "increasing positive u16 factors")
    initial = []
    for ad in range(2):
        rows = defaultdict(lambda: array("H"))
        for g in domain:
            for key in set(predictions(bank, 0, ad, g)):
                rows[key].append(g)
        initial.append(rows)
    for ad in range(2):
        matches = {}
        for d in descriptors:
            rows = defaultdict(lambda: array("H"))
            for f in domain:
                for key in set(predictions(bank, d, ad, f)):
                    if key in initial[0] or key in initial[1]:
                        rows[key].append(f)
            matches[d] = rows
        for other, index in enumerate(initial):
            yield ad, other, [{UNPACK(k): (fs, index[k]) for k, fs in rows.items() if k in index}
                              for rows in matches.values()]


def restrict(rows, ceiling=65535, equal=False):
    """Constrain factors before calculating distances between observations."""
    out = {}
    for matrix, (fs, gs) in rows.items():
        fs, gs = fs[:bisect_right(fs, ceiling)], gs[:bisect_right(gs, ceiling)]
        if equal:
            fs = gs = sorted(set(fs).intersection(gs))
        if fs and gs:
            out[matrix] = fs, gs
    return out


def frontier(a, b):
    """Nondominated pairs of drift bounds and one joint witness per pair."""
    best = {}
    for (m, (fs, gs)), (n, (ft, gt)) in product(a.items(), b.items()):
        # For a fixed matrix at each input, the two hypotheses can choose
        # factors independently. Each one therefore attains its own minimum.
        x, f34, f158 = nearest(fs, ft)
        y, g34, g158 = nearest(gs, gt)
        candidate = (y, f34, f158, g34, g158, m, n)
        if x not in best or candidate < best[x]:
            best[x] = candidate
    out = {}
    last = 65536
    for x, (y, *witness) in sorted(best.items()):
        if y < last:
            out[x, y] = witness
            last = y
    return out


def example(bank, ads, others, values):
    f, t, g, u, m, n = values

    def side(ds, spaces, factors):
        indices = []
        for d, ad, factor, target in zip(ds, spaces, factors, (m, n)):
            index = next(i for i in range(9) if cc0(bank[d, i, ad], factor) == target)
            indices.append(index)
        return {"spaces": [SPACES[i] for i in spaces], "factors": factors, "indices": indices}

    return {"drifts": [abs(f - t), abs(g - u)], "selected": side((8, 4), ads, [f, t]),
            "initial": side((0, 0), others, [g, u]), "cc0": [list(m), list(n)]}


def survey(bank, ceiling, domain=FACTORS):
    per_space = []
    full = {}
    for ad, other, (a, b) in collisions(bank, domain):
        full[ad, other] = a, b
        same = frontier(restrict(a, equal=True), restrict(b, equal=True))
        limited = frontier(restrict(a, ceiling), restrict(b, ceiling))
        free = frontier(a, b)
        per_space.append({
            "selected_space": SPACES[ad], "initial_space": SPACES[other],
            "shared_matrix_counts": [len(a), len(b)],
            "minimum_bounds": [list(p) for p in free],
            "without_selector_4": [list(p) for p in limited],
            "equal_factors_per_input": min((x for x, _ in same), default=None),
        })
    return per_space, full


def analyze():
    def read(name):
        return json.loads((DATA / name).read_text(encoding="utf-8"))

    engine = Engine.load()
    pairs = read("cross-cc0-pairs.json")
    selection = read("cross-selection.json")
    isp = read("isp-paths.json")
    require(all(record["decoded_sha256"] == SOURCE for record in (engine.tables, pairs, selection, isp)),
            "source identity")
    bank, desc = products(engine)
    require(pairs["controls"] == controls(selection, desc) and desc[9] == 0 and
            selection["rgby_sha256"] == pairs["selection_sha256"], "input identity")
    rule = isp["CC0_coefficient_math"]["factor"]
    multipliers = rule["multipliers"]
    require(multipliers == [64, 91, 128, 181, 256] and rule["fallback_multiplier"] == 128
            and rule["divisor"] == 256, "factor rule")
    ceiling = max(multipliers[:4] + [rule["fallback_multiplier"]]) * 65535 // rule["divisor"]
    rows, full = survey(bank, ceiling)
    a, b = full[1, 1]
    free = frontier(a, b)
    limited = frontier(restrict(a, ceiling), restrict(b, ceiling))
    same = frontier(restrict(a, equal=True), restrict(b, equal=True))
    # A global lower bound must cover all four space combinations. In these
    # data Adobe RGB on both sides also supplies every global witness.
    for row in rows:
        for field, points in (("minimum_bounds", free), ("without_selector_4", limited)):
            for x, y in row[field]:
                require(any(u <= x and v <= y for u, v in points), "uncovered space combination")
        known = row["equal_factors_per_input"]
        require(known is None or known >= min(same)[0], "equal factors")
    # Without selector 4, input 34 alone has few possible collisions.
    short = sorted({(f, g) for first, _ in full.values()
                    for fs, gs in restrict(first, ceiling).values() for f, g in product(fs, gs)})
    changed = frontier(a, full[0, 1][1])
    require((0, 0) in changed, "space change")
    adobe = (1, 1)
    return {
        "scope": "Public model only. Inputs [34,158]. Ordered hypotheses [selected,initial], "
                 "descriptors [8,4] vs [0,0]. Independent indices 0..8 per input and hypothesis. "
                 "Positive u16 factors, one space per hypothesis unless explicitly changed. "
                 "Drift is the absolute difference between inputs within a hypothesis. "
                 "A collision exists inside a pair of bounds iff both bounds meet or exceed "
                 "one listed minimum pair. No measured reachability, dispatch, pixels or JPEG.",
        "decoded_sha256": SOURCE, "selection_sha256": pairs["selection_sha256"],
        "maximum_factor_without_selector_4": ceiling,
        "input34_factor_pairs_without_selector_4": [list(p) for p in short],
        "by_space": rows,
        "first_common_bound": min(max(x, y) for x, y in free),
        "minimum_examples": [example(bank, adobe, adobe, v) for v in free.values()],
        "without_selector_4": [example(bank, adobe, adobe, v) for v in limited.values()],
        "equal_factors_per_input": example(bank, adobe, adobe, same[min(same)]),
        "selected_space_changes": example(bank, (1, 0), adobe, changed[0, 0]),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
