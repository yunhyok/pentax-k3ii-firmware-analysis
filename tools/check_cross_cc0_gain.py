"""K-3 II CC0 at one gain and two independently chosen multipliers.

SPDX-License-Identifier: GPL-2.0-only
Public records and models only. No firmware execution or camera I/O.
"""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack

from check_cross_cc0_drift import collisions
from check_cross_cc0_limits import U16, identify
from check_cross_cc0_pairs import FACTORS, SPACES, controls, first
from check_cross_matrix_groups import DATA, SOURCE, require
from check_cross_mode9 import Engine, cc0, products

MULT = (64, 91, 128, 181, 256)
ZERO = (0,) * 9
SIDES = (("selected", (8, 4)), ("initial", (0, 0)))


def gain_masks(factors):
    """Invert runs of sorted distinct factors into five bit sets of u16 gains."""
    out = [0] * len(MULT)
    start = prev = None

    def add(lo, hi):
        # lo <= floor(gain*m/256) < hi. Both gain bounds round up.
        for i, m in enumerate(MULT):
            a = (256 * lo + m - 1) // m
            b = min(U16, (256 * hi + m - 1) // m)
            if a < b:
                out[i] |= ((1 << (b - a)) - 1) << a

    for f in factors:
        require(type(f) is int and 0 <= f < U16 and (start is None or prev < f),
                "expected increasing u16 factors")
        if start is None or f != prev + 1:
            if start is not None:
                add(start, prev + 1)
            start = f
        prev = f
    if start is not None:
        add(start, prev + 1)
    return {i: mask for i, mask in enumerate(out) if mask}


def intervals(mask):
    """Convert a gain bit set to closed intervals."""
    out = []
    while mask:
        lo = first(mask)
        rest = mask + (1 << lo)
        hi = first(rest)
        out.append([lo, hi - 1])
        mask &= rest
    return out


def common_gain(a, b):
    """Return selector pairs and gains within one hypothesis, in input order."""
    return {(x, y): both for x, g in a.items() for y, h in b.items() if (both := g & h)}


def explain_gain(bank, matrix34, matrix158):
    """All common gains per hypothesis, space and selector pair, including zero."""
    def mask(d, ad, matrix):
        part = {k: v for k, v in bank.items() if k[0] == d and k[2] == ad}
        return gain_masks(sorted({f for f, _ in identify(part, matrix)}))

    result = {}
    for name, (a, b) in SIDES:
        result[name] = {}
        for ad, space in enumerate(SPACES):
            options = common_gain(mask(a, ad, matrix34), mask(b, ad, matrix158))
            result[name][space] = {pair: intervals(g) for pair, g in options.items()}
    return result


def observations(a, b):
    """Join the two exact CC0 outputs. Keep the gain constraint on each side."""
    def masks(rows):
        return [(m, gain_masks(f), gain_masks(g)) for m, (f, g) in rows.items()]

    for (m, f, g), (n, t, u) in product(masks(a), masks(b)):
        left = common_gain(f, t)
        if left and (right := common_gain(g, u)):
            yield (m, n), left, right


def example(bank, candidate):
    _, x, y, p, q, ad, other, pair = candidate
    out = {"cc0": [list(m) for m in pair]}
    for (name, ds), gain, selectors, space in zip(SIDES, (x, y), (p, q), (ad, other)):
        factors = [gain * MULT[s] // 256 for s in selectors]
        indices = [next(i for i in range(9) if cc0(bank[d, i, space], f) == m)
                   for d, f, m in zip(ds, factors, pair)]
        out[name] = {"space": SPACES[space], "gain": gain, "selectors": list(selectors),
                     "factors": factors, "indices": indices}
    return out


def summarize(hits, change):
    """Count unique ordered matrix pairs, never the number of explanations."""
    counts = Counter()
    patterns = set()
    equal_gain = {}
    for pair, choices in hits.items():
        flags = set()
        for p, q, g, h in choices:
            if change and (p[0] == p[1] or q[0] == q[1]):
                continue
            patterns.add((p, q))
            flags.add("any")
            if p[0] == q[0]:
                flags.add("same_selector34")
            if p[1] == q[1]:
                flags.add("same_selector158")
            if p == q:
                flags.add("same_selectors")
            if g & h:
                flags.add("same_gain")
                equal_gain[p, q] = equal_gain.get((p, q), 0) | (g & h)
        counts.update(flags)
    return {
        "matrix_pairs": {k: counts[k] for k in
                         ("any", "same_selector34", "same_selector158", "same_selectors", "same_gain")},
        "selector_patterns": len(patterns),
        "unchanged_initial_classes": sorted({q[0] for _, q in patterns if q[0] == q[1]}),
        "selected_selectors": [list(p) for p in sorted({p for p, q in patterns})],
        "same_gain_intervals": [{"selected": list(p), "initial": list(q), "gains": intervals(mask)}
                                for (p, q), mask in sorted(equal_gain.items())],
    }


def analyze():
    def read(name):
        return json.loads((DATA / name).read_text(encoding="utf-8"))

    engine = Engine.load()
    selection, pairs = read("cross-selection.json"), read("cross-cc0-pairs.json")
    isp, drift = read("isp-paths.json"), read("cross-cc0-drift.json")
    require(all(r["decoded_sha256"] == SOURCE for r in (engine.tables, selection, pairs, isp, drift)),
            "source identity")
    bank, desc = products(engine)
    require(controls(selection, desc) == pairs["controls"] and desc[9] == 0 and
            selection["rgby_sha256"] == pairs["selection_sha256"] == drift["selection_sha256"],
            "input identity")
    rule = isp["CC0_coefficient_math"]["factor"]
    require(tuple(rule["multipliers"]) == MULT and rule["fallback_multiplier"] == MULT[2]
            and rule["divisor"] == 256 and rule["gain_object_offset"] == 0x210
            and rule["selector_object_offset"] == 0x212, "factor rule")
    require(set(identify(bank, ZERO)) == {(0, k) for k in bank}, "zero output preimages")

    by_space, hits, candidates, shared, mixed = [], {}, [], [], []
    for ad, other, (a, b) in collisions(bank, FACTORS):
        row = drift["by_space"][2 * ad + other]
        require([row["selected_space"], row["initial_space"]] == [SPACES[ad], SPACES[other]]
                and [len(a), len(b)] == row["shared_matrix_counts"], "positive factor overlap")
        # Zero produces only ZERO, and all its preimages were checked above.
        a[ZERO] = b[ZERO] = ([0], [0])
        counts = Counter()
        for pair, left, right in observations(a, b):
            category = ("both_zero" if pair == (ZERO, ZERO) else
                        "zero34" if pair[0] == ZERO else "zero158" if pair[1] == ZERO else "positive")
            counts[category] += 1
            if category in ("both_zero", "zero34"):
                continue
            if category == "positive":
                require(ad == other == 1, "positive overlap outside Adobe RGB")
                hits[pair] = []
            for (p, g), (q, h) in product(left.items(), right.items()):
                x, y = first(g), first(h)
                if category == "zero158":
                    if p == q and g & h:
                        z = first(g & h)
                        mixed.append((z, z, z, p, q, ad, other, pair))
                    continue
                hits[pair].append((p, q, g, h))
                candidates.append((max(x, y), x, y, p, q, ad, other, pair))
                if g & h:
                    z = first(g & h)
                    shared.append((z, z, z, p, q, ad, other, pair))
        by_space.append({"selected": SPACES[ad], "initial": SPACES[other], "matrix_pairs":
                         {k: counts[k] for k in ("positive", "zero34", "zero158", "both_zero")}})

    # Include *all* positive factor preimages of each ambiguous first observation.
    first_matrices = []
    for m in sorted({m for m, n in hits}):
        indices = {name: sorted({k[1] for f, k in identify(bank, m) if k[0] == ds[0] and k[2] == 1})
                   for name, ds in SIDES}
        first_matrices.append({"cc0": list(m), "indices": indices})
    digest = sha256(b"".join(pack("<18h", *m, *n) for m, n in sorted(hits))).hexdigest()
    return {
        "scope": "Public model only. Inputs [34,158], descriptors [8,4] selected vs [0,0] initial. "
                 "One u16 gain and color space per hypothesis. Selectors and indices independent "
                 "at each input unless constrained. Selector 2 includes the fallback multiplier. "
                 "Count distinct ordered CC0 pairs. Zero34 and zero158 mean only that factor is zero. "
                 "No observed dispatch, reachability, camera pixels or JPEG.",
        "decoded_sha256": SOURCE, "selection_sha256": selection["rgby_sha256"],
        "by_space": by_space,
        "positive": {
            "allow_unchanged": summarize(hits, False),
            "require_change_in_both": summarize(hits, True),
            "sorted_pairs_le_i16_sha256": digest,
            "first_matrices_adobe_rgb": first_matrices,
            "minimum_selected_gain": min(c[1] for c in candidates),
            "minimum_max_gain": example(bank, min(candidates)),
            "minimum_same_gain": example(bank, min(shared)),
        },
        "zero158_same_settings": example(bank, min(mixed)),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
