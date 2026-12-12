"""K-3 II CC0 identifiability over all unsigned 16-bit factors.

SPDX-License-Identifier: GPL-2.0-only
The survey groups exact 9-tuples across *different* factors as well as
different tables. The separate inverse uses off-diagonal constraints, so
it can check individual observations without building the full catalog.
"""

import argparse
from array import array
from itertools import groupby
import json
from pathlib import Path
from struct import Struct

from check_cross_matrix_groups import DATA, SOURCE, require
from check_cross_mode9 import Engine, cc0, factors, products

U16 = 1 << 16
OFF_DIAGONAL = (1, 2, 3, 5, 6, 7)


def spans(raw, value):
    """Half-open factor intervals matching one wrapped, clipped off-diagonal."""
    if not raw:
        if not value:
            yield 0, U16
        return
    low = -32768 if value == -2048 else value
    high = 32767 if value == 2047 else value
    if raw < 0:
        low, high = -high, -low
    a = abs(raw)
    # low <= floor(a*f/4096) <= high on each possible wrap.
    while low <= a * (U16 - 1) // 4096:
        start = max(0, (low * 4096 + a - 1) // a)
        stop = min(U16, ((high + 1) * 4096 + a - 1) // a)
        if start < stop:
            yield start, stop
        low += U16
        high += U16


def identify(bank, matrix):
    """All (factor, key) matches, including observations with no interior row."""
    matrix = tuple(matrix)
    require(len(matrix) == 9 and all(type(x) is int and -2048 <= x <= 2047 for x in matrix),
            "expected nine signed 12-bit coefficients")
    for key, raw in bank.items():
        possible = [(0, U16)]
        for i in OFF_DIAGONAL:
            possible = [(max(a, c), min(b, d)) for c, d in spans(raw[i], matrix[i])
                        for a, b in possible if a < d and c < b]
            if not possible:
                break
        for start, stop in possible:
            for f in range(start, stop):
                if cc0(raw, f) == matrix:
                    yield f, key


def probes(bank):
    boundaries = {}
    for f in (395, 523):
        unique = no_row = 0
        for key, raw in bank.items():
            matrix = cc0(raw, f)
            no_row += factors(matrix) is None
            unique += list(identify(bank, matrix)) == [(f, key)]
        boundaries[str(f)] = {"without_interior_row": no_row, "unique": unique}

    def case(f, desc, index, adobe):
        return {"factor": f, "descriptor": desc, "index": index,
                "space": "Adobe RGB" if adobe else "sRGB"}

    examples = []
    for a, b in (
        ((6, 1, 6, True), (6, 3, 5, True)),
        ((744, 8, 8, False), (745, 8, 8, False)),
        ((856, 0, 3, False), (857, 0, 3, False)),
        ((3106, 4, 8, True), (8028, 3, 4, False)),
        ((3558, 4, 8, True), (8331, 0, 8, True)),
    ):
        hits = list(identify(bank, cc0(bank[a[1:]], a[0])))
        require(all((k[0], k[1:]) in hits for k in (a, b)), "missing collision")
        examples.append({"left": case(*a), "right": case(*b), "matches": len(hits)})
    # Probe the gap and both neighbors independently of the forward catalog.
    def possible_tables(f):
        matrix = cc0(bank[0, 8, True], f)
        return sorted({key[0] for _, key in identify(bank, matrix)})

    gap = []
    for tables, fs in groupby(range(8330, 8446), possible_tables):
        values = list(fs)
        gap.append({"interval": [values[0], values[-1]], "descriptors": tables})
    return {"boundaries": boundaries, "collisions": examples, "initial_index8_adobe": gap}


def catalog(bank, domain):
    """Keep only packed outputs and candidate IDs, expanding groups on collision."""
    pack = Struct("<9h").pack
    groups = {}
    for i, raw in enumerate(bank.values()):
        for f in domain:
            output = pack(*cc0(raw, f))
            candidate = i * U16 + f
            previous = groups.get(output)
            if previous is None:
                groups[output] = candidate
            elif isinstance(previous, int):
                groups[output] = array("I", (previous, candidate))
            else:
                previous.append(candidate)
    return groups


def summary(domain, failed, width):
    """A factor qualifies only if *all* width inputs have the property."""
    intervals = []
    for f in domain:
        if failed[f]:
            continue
        if intervals and intervals[-1][1] == f - 1:
            intervals[-1][1] = f
        else:
            intervals.append([f, f])
    return {
        "unambiguous_inputs": len(domain) * width - sum(failed),
        "guaranteed_factors": sum(b - a + 1 for a, b in intervals),
        "intervals": intervals,
    }


def survey(bank, domain=range(U16)):
    """Classify the entire preimage of each matrix before marking failures."""
    descriptors = [key[0] for key in bank]
    require(0 < len(bank) <= 255, "counts must fit in a byte")
    require(domain and list(domain) == sorted(set(domain)) and 0 <= domain[0] <= domain[-1] < U16,
            "expected increasing unsigned factors")
    full, table, binary, initial_full, initial_table = (bytearray(U16) for _ in range(5))
    groups = catalog(bank, domain)
    singletons = mixed = mixed_initial = 0
    largest = 1
    for hits in groups.values():
        if isinstance(hits, int):
            singletons += 1
            continue
        largest = max(largest, len(hits))
        tables = {descriptors[h // U16] for h in hits}
        several = len(tables) > 1
        crosses_initial = several and 0 in tables
        mixed += several
        mixed_initial += crosses_initial
        for h in hits:
            i, f = divmod(h, U16)
            full[f] += 1
            table[f] += several
            binary[f] += crosses_initial
            if descriptors[i] == 0:
                initial_full[f] += 1
                initial_table[f] += several
    n = len(bank)
    shared = descriptors.count(0)
    require(singletons + sum(full) == len(domain) * n, "input accounting")
    return {
        "inputs": n * len(domain), "distinct_matrices": len(groups),
        "singletons": singletons, "largest_group": largest,
        "multiple_descriptors": mixed, "initial_and_other": mixed_initial,
        "all_inputs": {
            "all_parameters": summary(domain, full, n),
            "descriptor": summary(domain, table, n),
            "initial_or_other": summary(domain, binary, n),
        },
        "initial_inputs": {
            "all_parameters": summary(domain, initial_full, shared),
            "descriptor": summary(domain, initial_table, shared),
        },
    }


def analyze():
    engine = Engine.load()
    prior = json.loads((DATA / "cross-mode9.json").read_text(encoding="utf-8"))
    require(engine.tables["decoded_sha256"] == prior["decoded_sha256"] == SOURCE, "source identity")
    bank, desc = products(engine)
    require(len(bank) == prior["factor_ranges"]["table_space_index_cases"], "bank size")
    return {
        "scope": "Public model only. Modes 0..9, all indices including mode 6, both spaces. "
                 "Compare all 16-bit factors across inputs. Initial means Desc[0]. "
                 "Intervals include both ends. No observed dispatch, pixels or JPEG.",
        "decoded_sha256": SOURCE,
        "mode_to_descriptor": {str(m): desc[m] for m in sorted(desc)},
        "probes": probes(bank),
        "survey": survey(bank),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
