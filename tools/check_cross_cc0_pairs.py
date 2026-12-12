"""Compare K-3 II CC0 table choices at fixed or unknown shared factors.

SPDX-License-Identifier: GPL-2.0-only
Only public records and models are used. Each observation may use its own
saturation index under either hypothesis. No firmware execution or device I/O.
"""

import argparse
from array import array
from collections import defaultdict
from functools import lru_cache
from itertools import combinations, product
import json
from pathlib import Path
from struct import Struct

from check_cross_cc0_limits import identify
from check_cross_matrix_groups import DATA, SOURCE, partition, require
from check_cross_mode9 import Engine, cc0, choose, products

SPACES = ("sRGB", "Adobe RGB")
FACTORS = range(1, 65536)
PACK = Struct("<9h").pack
TRIALS = ((4, 5), (4, 5, 0), (4, 8))


def controls(selection, desc):
    groups, _ = partition(selection)
    pairs = [[i, j] for group in groups for (i, a), (j, b) in combinations(group, 2)
             if {desc[a], desc[b]} == {4, 8}]
    require(pairs == [[34, 158]], "same RGBY pair")
    cases = {str(c): desc[choose(c)[1][0]] for c in (23, 153, 72, 171, 34, 158)}
    require(list(cases.values()) == [0, 4, 0, 5, 8, 4], "control tables")
    a, b = (choose(c)[1] for c in pairs[0])
    require(a[3:5] == b[3:5] and a[6:] == b[6:], "key, contrast, channel order")
    require(all(a[i] != b[i] for i in (1, 2, 5)), "other fields")
    return {"selected_descriptors": cases, "same_rgby_4_8": pairs}


def explain_pair(bank, matrix34, matrix158):
    """Return all shared positive (factor, space) choices in each hypothesis."""
    def matches(d, matrix):
        subset = {key: raw for key, raw in bank.items() if key[0] == d}
        return {(f, SPACES[key[2]]) for f, key in identify(subset, matrix) if f}

    return {"initial": matches(0, matrix34) & matches(0, matrix158),
            "selected": matches(8, matrix34) & matches(4, matrix158)}


def predictions(bank, d, adobe, f):
    return [PACK(*cc0(bank[d, i, adobe], f)) for i in range(9)]


def fixed(rows):
    """One (factor, space) shared by both explanations. Preserve index multiplicity."""
    seen = defaultdict(list)
    for d, values in rows.items():
        for i, value in enumerate(values):
            seen[value].append((d, i))
    collisions = set()
    for hits in seen.values():
        if len(hits) > 1:
            for (a, i), (b, j) in combinations(hits, 2):
                if a != b:
                    collisions.add((min(a, b), max(a, b), i == j))
    return {
        "all_disjoint": not collisions,
        "initial_disjoint": not any(a == 0 for a, _, _ in collisions),
        "selected_4_8_overlap": any((4, 8, e) in collisions for e in (False, True)),
        **{f"initial_vs_{d}_overlap": any((0, d, e) in collisions for e in (False, True))
           for d in (4, 5, 8)},
        **{f"initial_vs_{d}_equal_index_overlap": (0, d, True) in collisions for d in (4, 5, 8)},
    }


def append_factor(intervals, f):
    if intervals and intervals[-1][1] == f - 1:
        intervals[-1][1] = f
    else:
        intervals.append([f, f])


def initial_factors(bank, adobe, domain):
    """Inverted index of exact matrices. Expand postings to bit sets only on demand."""
    postings = defaultdict(lambda: array("H"))
    for g in domain:
        for key in set(predictions(bank, 0, adobe, g)):
            postings[key].append(g)

    @lru_cache(maxsize=4096)
    def matching(key):
        values = postings.get(key)
        if not values:
            return 0
        if len(values) == 1:
            return 1 << values[0]
        bits = bytearray(8192)
        for g in values:
            bits[g // 8] |= 1 << (g % 8)
        return int.from_bytes(bits, "little")

    def possible(row):
        mask = 0
        for key in row:
            mask |= matching(key)
        return mask
    return possible


def first(mask):
    return (mask & -mask).bit_length() - 1


def survey(bank, domain=FACTORS):
    """For each selected f, intersect candidate initial g values across observations."""
    require(domain and sorted(set(domain)) == list(domain) and 0 < domain[0] <= domain[-1] < 65536,
            "expected increasing positive u16 factors")
    ds = sorted({d for d, _, _ in bank})
    require(all(cc0(raw, 0) == (0,) * 9 for raw in bank.values()), "zero factor")
    possible = [initial_factors(bank, ad, domain) for ad in (False, True)]
    shared = {}
    counts = []
    remaining = set(combinations(ds, 2))
    certificates = defaultdict(set)
    for ad, space in enumerate(SPACES):
        intervals = {}
        stats = {(other, trial): {"initial_space": SPACES[other], "selected_space": space,
                                  "selected_descriptors": list(trial), "factor_pairs": 0}
                 for other, trial in product(range(2), TRIALS)}
        for f in domain:
            rows = {d: predictions(bank, d, ad, f) for d in ds}
            for key, value in fixed(rows).items():
                bucket = intervals.setdefault(key, [])
                if value:
                    append_factor(bucket, f)
            for other, lookup in enumerate(possible):
                # Every trial needs Desc[4]. The optional Desc[0] control can
                # be repeated without further restriction when indices are free.
                common = lookup(rows[4])
                if common:
                    both = common & lookup(rows[5])
                    hits = {(4, 5): both,
                            (4, 5, 0): both & lookup(rows[0]) if both else 0,
                            (4, 8): common & lookup(rows[8])}
                    for trial, overlap in hits.items():
                        if overlap:
                            entry = stats[other, trial]
                            entry["factor_pairs"] += overlap.bit_count()
                            entry.setdefault("example_selected_initial", [f, first(overlap)])
                # A single Adobe RGB witness eliminates a pair as a universal
                # discriminator. A witness also covers subsets and repetitions.
                if ad and other and remaining:
                    masks = {d: lookup(rows[d]) for d in {x for p in remaining for x in p}}
                    for a, b in tuple(remaining):
                        overlap = masks[a] & masks[b]
                        if overlap:
                            certificates[f, first(overlap)].update((a, b))
                            remaining.remove((a, b))
        shared[space] = intervals
        counts.extend(stats.values())
    witnesses = [{"selected_factor": f, "initial_factor": g, "descriptors": sorted(group)}
                 for (f, g), group in sorted(certificates.items())]
    return {
        "fixed_positive_factor_and_space": shared,
        "unknown_positive_factor_and_space": counts,
        "adobe_rgb_counterexamples": witnesses,
        "pairs_without_adobe_rgb_counterexample": [list(p) for p in sorted(remaining)],
    }


def analyze():
    engine = Engine.load()
    bank, desc = products(engine)
    selection = json.loads((DATA / "cross-selection.json").read_text(encoding="utf-8"))
    prior = json.loads((DATA / "cross-cc0-limits.json").read_text(encoding="utf-8"))
    require(selection["decoded_sha256"] == engine.tables["decoded_sha256"] ==
            prior["decoded_sha256"] == SOURCE, "source identity")
    require({str(k): v for k, v in desc.items()} == prior["mode_to_descriptor"], "table mapping")
    pair_controls = controls(selection, desc)
    result = survey(bank)
    require(result["pairs_without_adobe_rgb_counterexample"] == [[4, 8]], "remaining pair")
    require(not any(s["selected_4_8_overlap"] for s in result["fixed_positive_factor_and_space"].values()),
            "equal matrices on selected 4, 8")
    require(all(r["factor_pairs"] == 0 for r in result["unknown_positive_factor_and_space"]
                if tuple(r["selected_descriptors"]) == (4, 8)), "pair not universal")
    return {
        "scope": "Public model only, modes 0..9. Separate indices 0..8 per input and hypothesis "
                 "except equal_index tests. Closed intervals for factors 1..65535. Zero yields "
                 "all zeros. Unknown case shares one factor and space within each hypothesis, "
                 "possibly different between hypotheses. Count ordered (selected, initial) factor "
                 "pairs once per space combination. No measured dispatch, pixels or JPEG.",
        "decoded_sha256": SOURCE, "selection_sha256": selection["rgby_sha256"],
        "controls": pair_controls, **result,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
