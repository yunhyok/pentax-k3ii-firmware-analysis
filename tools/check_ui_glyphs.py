"""Compare K-3 II glyph output records without loading firmware or running A32.

SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import ast
from hashlib import sha256
from itertools import combinations, permutations, product
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
SECTION = "0x873964..0x873a58"
CONDITIONS = ((0, False), (9, False), (10, False), (10, True))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def harness(script, raw):
    """Check the sources of the fixture fields and the width of the two output reads."""
    tree = ast.parse(script)
    emulate, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "emulate"]
    loop, = [s for s in emulate.body if isinstance(s, ast.For) and ast.unparse(s.iter) == "RESOURCES"]
    if raw:
        loop, = [s for s in loop.body if isinstance(s, ast.For)]
        require(ast.literal_eval(loop.iter) == tuple((a, int(f)) for a, f in CONDITIONS),
                "RAW trial order")
    expressions = {ast.dump(n) for n in ast.walk(loop)}
    inputs = """
write(renderer_global + 8, active, 'B')
write(label + 0xAC, forced, 'B')
locale = 0 if forced else active
glyph, width, payload = glyph_record(data, row, locale)
run(0x873A1C, 0, label, end=0x873A58)
text = reg('sp') + 12
size = read(text + 4, 'H')
output = bytes(vm.mem_read(read(text), size * 2))
""" if raw else """
run(0x873A1C, 0, leaf, end=0x873A58)
descriptor = reg('sp') + 12
units = read(descriptor + 4, 'H')
_, width, source = glyph_record(data, resource, 0)
output = bytes(vm.mem_read(read(descriptor), units * 2))
"""
    require(all(ast.dump(s) in expressions for s in ast.parse(inputs).body), "glyph input or output")
    calls = [n for n in ast.walk(loop) if isinstance(n, ast.Call) and ast.unparse(n.func) == "require"]
    checks = [(ast.unparse(n.args[0]), ast.unparse(n.args[1])) for n in calls]
    last = ("glyph_sizes[-1]", "size * 2") if raw else ("glyph_allocation_sizes[-1]", "len(expected)")
    require(last in checks and ("output", "expected") in checks, "allocation and output checks")
    if raw:
        verify, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "verify_static"]
        pairs = {(ast.dump(n.args[0]), ast.dump(n.args[1])) for n in ast.walk(verify)
                 if isinstance(n, ast.Call) and ast.unparse(n.func) == "require"}
        alias = ("unpack_from('<5I', data, 0x9938E8)", "(0x01500049, 3, BASE + 0xE3FE34, 3, 0)")
        require(tuple(ast.dump(ast.parse(x, mode="eval").body) for x in alias) in pairs,
                "static title alias")


def digest(label, width):
    """Hash only the public English label or the empty string, including the terminator."""
    h = sha256()
    for ch in label:
        h.update((ord(ch) - 0x1E).to_bytes(width, "little"))
    h.update(bytes(width))
    return h.hexdigest()


def outputs(data, raw):
    resources = [r for r in data["resources"] if raw or r["type"] != 2]
    trials = data["original_a32"]["text_cases"]
    conditions = CONDITIONS if raw else ((None, None),)
    require(len(resources) == (3 if raw else 5), "text widget count")
    if raw:
        require([r["widget_id"] for r in resources] == [0x01500040, 0x01500043, 0x01500044],
                "RAW widget order")
    result = []
    for (r, (active, force)), t in zip(product(resources, conditions), trials, strict=True):
        label = r["label"]
        widget = r["widget_id" if raw else "widget"]
        english = r["english_glyphs" if raw else "english_source"]
        require(r["record"] == data["screen"]["widget_table"] + 20 * (widget & 0xFFF)
                and label == t["label"], "widget join")
        require(r["english_glyph_sha256" if raw else "glyph_sha256"] == digest(label, 1),
                "English input hash")
        if raw:
            locale = 0 if force else active
            require(type(t["active_locale_index"]) is int and t["active_locale_index"] == active
                    and t["force_index_zero"] is force and type(t["used_locale_index"]) is int
                    and t["used_locale_index"] == locale, "locale conditions")
            source = t["source"]
            require(type(t["source_unit_bytes"]) is int and t["source_unit_bytes"] ==
                    (2 if locale == 10 else 1) and (locale != 0 or source == english), "source")
            units, hashed = t["output_units_including_terminator"], t["output_sha256"]
        else:
            require(widget == t["widget"], "color widget")
            locale, source = 0, english  # comparison reference, not a traced locale
            units, hashed = t["units_including_terminator"], t["prepared_sha256"]
        require(type(units) is int and 0 < units <= 65535 and len(bytes.fromhex(hashed)) == 32,
                "unsigned 16-bit count and digest")
        if locale != 10:
            text = label if locale == 0 else ""
            require(units == len(text) + 1 and hashed == digest(text, 2), "prepared output")
        result.append((widget, r["locale_row"], locale, source, units, hashed))
    if raw:
        # Distinct trial addresses are reference offsets, not an A32 read trace.
        for i in (0, 9, 10):
            spans = sorted({(s, s + n * (2 if i == 10 else 1))
                            for _, _, j, s, n, _ in result if j == i})
            require(len(spans) == 3 and all(left[1] == right[0] for left, right in zip(spans, spans[1:])),
                    "RAW neighboring reference offsets")
    return result


def assignment_model(raw):
    """Permute the three source offsets separately for each reference index."""
    observed = {(i, w): (n, h) for w, _, i, _, n, h in raw}
    widgets = sorted({w for _, w in observed})
    options = list(permutations(widgets))
    indexes = (0, 9, 10)
    by_length = by_hash = fixed = 0
    for candidate in product(options, repeat=3):
        pairs = [(observed[i, w], observed[i, v]) for i, perm in zip(indexes, candidate)
                 for w, v in zip(widgets, perm)]
        by_length += all(a[0] == b[0] for a, b in pairs)
        if all(a == b for a, b in pairs):
            by_hash += 1
            fixed += len(set(candidate)) == 1
    return {"assumption": "Bijective reassignment within each RAW index 0, 9, 10. Forced 0 "
                          "reuses index 0. Compare outputs only, no source address observation.",
            "tested": len(options) ** 3, "matching_counts": by_length,
            "matching_counts_and_hashes": by_hash, "of_those_same_permutation_at_all_indices": fixed}


def analyze():
    files = {p: (ROOT / p).read_bytes() for p in ("analysis/ui-resources.json", "analysis/color-ui.json",
                                                  "verify_ui_resources.py", "verify_color_ui.py")}
    raw_data, color_data, raw_code, color_code = files.values()
    raw, color = map(json.loads, (raw_data, color_data))
    require(raw["decoded_sha256"] == color["decoded_sha256"] == IMAGE and
            raw["range_hashes"][SECTION] == color["range_hashes"][SECTION], "recorded identity")
    harness(raw_code, True)
    harness(color_code, False)
    a, b = outputs(raw, True), outputs(color, False)
    cases = a + b
    require(len({r[0] for r in cases}) == len({r[1] for r in cases}) == 8 and
            a[0][:2] == (0x01500040, 0xE3FE34), "widget and locale row")
    slots = {(w, i): (s, n, h) for w, _, i, s, n, h in cases}
    require(len(slots) == len({r[3] for r in cases}) == 14 and
            all(slots[w, i] == (s, n, h) for w, _, i, s, n, h in cases), "forced zero replay")
    ties = [(x, y) for x, y in combinations(cases, 2) if x[4] == y[4]]
    repeats = [j for j, (x, y) in enumerate(zip(a, a[1:]), 2) if x[4] == y[4]]
    return {
        "scope": "Published PC replay records and verifier source only. No new A32 or camera run.",
        "recorded_image_sha256": IMAGE,
        "input_sha256": {p: sha256(v).hexdigest() for p, v in files.items()},
        "shared_range": {SECTION: raw["range_hashes"][SECTION]},
        "static_only_alias": {"widget": "0x01500049", "locale_row": hex(a[0][1]), "text_cases": 0},
        "reference": "RAW used_locale_index, source and width are verifier calculations. "
                     "Color compares with index 0. Neither trial records which source was read.",
        "output": "Pointer at +0 and unsigned 16-bit count at +4. Output hash includes final zero.",
        "trials": len(cases), "unique_widget_and_reference_index": len(slots),
        "distinct_output_hashes": len({r[5] for r in cases}),
        "trials_with_recomputed_output_hash": sum(r[2] != 10 for r in cases),
        "raw_adjacent_reference_boundaries_checked": 6,
        "raw_index_9_reference_offsets": [hex(r[3]) for r in a if r[2] == 9],
        "equal_count_pairs": len(ties),
        "different_hash_among_ties": sum(x[5] != y[5] for x, y in ties),
        "same_hash_different_reference_offset": sum(x[5] == y[5] and x[3] != y[3] for x, y in ties),
        "raw_source_model": assignment_model(a),
        "allocation_check": {"raw_one_based_trials_matching_previous_byte_count": repeats,
                             "color_adjacent_matches": sum(x[4] == y[4] for x, y in zip(b, b[1:])),
                             "limit": "Last logged size alone does not certify a fresh allocation."},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = json.dumps(analyze(), indent=2)
    if args.compare:
        require(report == json.dumps(json.loads(args.compare.read_bytes()), indent=2), "snapshot differs")
    print(report)
