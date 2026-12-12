"""Identifiability of a single K-3 II mode 6 matrix from published records.

SPDX-License-Identifier: GPL-2.0-only
Each matrix may depend on at most one field, possibly mapping several values
to the same matrix. Compare whole matrices separately, ignoring output labels.
"""

import argparse
from collections import defaultdict
from itertools import combinations
import json
from math import comb
from pathlib import Path

from check_cross_matrix_groups import DATA, SOURCE, require
from check_cross_selection import RECIPE_FIELDS, choose

FIELDS = ("+0x08", "+0x10", "+0x14")
PAIRS = tuple(combinations(FIELDS, 2))


def samples(record):
    """Select generated mode 6 records independently of the fixed-record solver."""
    hashes = record["rgby_sha256_by_counter"]
    require(len(hashes) == record["counter_bytes"] == 256, "counter coverage")
    rows = {}
    for i in range(256):
        _, row = choose(i)
        if row and row[0] == 6:
            rows[i] = {f: row[RECIPE_FIELDS.index(int(f, 16))] for f in FIELDS}
    require(len(rows) == record["mode_counts"]["6"] == 17, "mode 6 coverage")
    require(len({hashes[i] for i in rows}) == 6, "mode 6 RGBY coverage")
    return rows


def partitions(levels, labels=()):
    """Canonical output equality classes, introducing new labels in order."""
    if len(labels) == len(levels):
        yield dict(zip(levels, labels))
        return
    for label in range(max(labels, default=-1) + 2):
        yield from partitions(levels, labels + (label,))


def patterns(rows, pairs):
    """For each pattern of differing pairs, count the candidate sources."""
    sources = defaultdict(set)
    for field in FIELDS:
        levels = sorted({row[field] for row in rows.values()})
        require(len(levels) <= 9, "more classes than candidate matrices")
        for labels in partitions(levels):
            output = {i: labels[row[field]] for i, row in rows.items()}
            different = tuple(k for k, (i, j) in enumerate(pairs) if output[i] != output[j])
            sources[different].add(field)
    return sources


def survey(sources, pairs):
    return {
        "pairs": len(pairs), "patterns": len(sources),
        "by_field": {f: sum(f in options for options in sources.values()) for f in FIELDS},
        "ambiguous_nonconstant": sum(bool(diff) and len(options) > 1
                                     for diff, options in sources.items()),
    }


def components(rows, ids, a, b):
    """An input links its two field values. A common output is constant per component."""
    groups = []
    for i in ids:
        linked = {(a, rows[i][a]), (b, rows[i][b])}
        for group in groups.copy():
            if linked & group:
                groups.remove(group)
                linked |= group
        groups.append(linked)
    return frozenset(map(frozenset, groups))


def minimum_plan(rows):
    # Preserving every component also covers every observed field value.
    # Missing a level hides a singleton change. Splitting a component lets
    # the two sources agree on the subset with different full predictions.
    target = {ab: components(rows, rows, *ab) for ab in PAIRS}
    lower = max(sum(len(g) - 1 for g in groups) for groups in target.values())
    for n in range(lower, len(rows) + 1):
        plans = [ids for ids in combinations(sorted(rows), n)
                 if all(components(rows, ids, *ab) == groups for ab, groups in target.items())]
        if plans:
            return {
                "components": {"/".join(ab): len(groups) for ab, groups in target.items()},
                "lower_bound": lower, "minimum_inputs": n, "subsets_checked_at_minimum": comb(len(rows), n),
                "minimum_plans": len(plans), "example": list(plans[0]),
            }
    raise ValueError("no complete plan")


def analyze():
    def read(name):
        return json.loads((DATA / name).read_text(encoding="utf-8"))

    record, prev = read("cross-selection.json"), read("cross-tone-groups.json")
    require(record["decoded_sha256"] == prev["decoded_sha256"] == SOURCE, "source identity")
    require(record["rgby_sha256"] == prev["selection_sha256"], "selection identity")
    rows = samples(record)
    hashes = record["rgby_sha256_by_counter"]
    pairs = list(combinations(rows, 2))
    same = [(i, j) for i, j in pairs if hashes[i] == hashes[j]]
    within, full = patterns(rows, same), patterns(rows, pairs)
    special = [i for i, r in rows.items() if r["+0x10"] == 7]
    require(special == [i for i, r in rows.items() if r["+0x14"] == 6] == [117],
            "shared exception")
    exceptions = {d: fs for d, fs in full.items() if d and len(fs) > 1}
    require(exceptions == {tuple(k for k, p in enumerate(pairs) if 117 in p): {"+0x10", "+0x14"}},
            "unexpected nonconstant ambiguity")
    hidden = [i for i, r in rows.items() if r["+0x10"] in (2, 7)]
    require(hidden == [117, 235] and all((i in hidden) == (j in hidden) for i, j in same),
            "same-RGBY counterexample")
    plan = minimum_plan(rows)
    subset = list(combinations(plan["example"], 2))
    require(len(patterns(rows, subset)) == len(full), "lossy plan")
    return {
        "scope": "Published selector model only. Equality of CC0 or YC separately, fixed state, "
                 "one deterministic field per matrix, merged values allowed. No dispatch or pixel observations.",
        "selection_sha256": record["rgby_sha256"],
        "observed_levels": {f: sorted({r[f] for r in rows.values()}) for f in FIELDS},
        "same_rgby": survey(within, same), "all": survey(full, pairs),
        "hidden_change_within_groups": hidden, "ambiguous_singleton": special,
        "complete_plan": plan,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
