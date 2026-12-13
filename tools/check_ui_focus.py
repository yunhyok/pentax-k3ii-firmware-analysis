"""Audit the published K-3 II focus checks and predict an untested widget lookup.

SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import ast
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
BASE = 0x01913000
LOOKUP = 0x70A1B8


def require(ok, message):
    if not ok:
        raise ValueError(message)


def contains(tree, source):
    nodes = {ast.dump(n) for n in ast.walk(tree)}
    require(all(ast.dump(n) in nodes for n in ast.parse(source).body), "fixture or lookup changed")


def focus_checks(code):
    """Locate actual comparisons in the Python verifier, independently of its JSON summary."""
    tree = ast.parse(code)
    contains(tree, """
ROOT = 0x01913000
widgets = {ROOT: 0x10060000, ROOT + 1: 0x10060400}
write(widgets[ROOT + 1], BASE + WRAPPER_VTABLE[3])
write(obj + 4, leaves[widget])
write(obj + 8, widget)
""")
    cases, = [n for n in ast.walk(tree) if isinstance(n, ast.For) and ast.unparse(n.iter) == "cases"]
    branch, = [n for n in cases.body if isinstance(n, ast.If) and ast.unparse(n.test) == "chosen is not None"]
    contains(branch, """
selected = CHOICES[chosen]
selected_pair = (selected, CAPTIONS[chosen])
""")
    reset, = [s for s in cases.body if isinstance(s, ast.For) and
              ast.unparse(s.iter) == "(*CHOICES, *CAPTIONS, *HELP, ROOT + 1)"]
    contains(reset, "write(widgets[widget] + 12, 0, 'B')")
    # Compare the order of the emulator calls and indexed widget reads.
    probes = sorted((n for n in ast.walk(cases) if isinstance(n, ast.Call) and
                     (ast.unparse(n.func) == "run" or
                      (ast.unparse(n.func) == "read" and isinstance(n.args[0], ast.BinOp)
                       and isinstance(n.args[0].left, ast.Subscript)))), key=lambda n: n.lineno)
    pair = ["read(widgets[widget] + 14, 'B')", "read(leaves[widget] + 81, 'B')",
            "read(leaves[widget] + k, 'H')"]
    expected = ["run(0x43795C, screen, end=0x43799C)", "run(0x6D5EC4, screen, 0)",
                "run(0x6D5ED0, screen, selected)", "run(0x6D5EC4, screen, 0)",
                *pair, "read(widgets[k] + 12, 'B')", "run(0x6D5EDC, screen, selected)",
                *pair, "run(0x6D5F38, screen, action, 0)", "run(0x6D5EC4, screen, 0)",
                "run(0x43795C, screen, end=0x43799C)"]
    require([ast.dump(n) for n in probes] == [ast.dump(ast.parse(s, mode="eval").body) for s in expected],
            "focus measurement order")
    init, = [n for n in cases.body if isinstance(n, ast.Expr) and
             ast.unparse(n.value) == "write(widgets[ROOT + 1] + 12, 1, 'B')"]
    require(reset.lineno < init.lineno < probes[0].lineno, "fixture before open")
    loops = [n for n in branch.body if isinstance(n, ast.For) and ast.unparse(n.iter) == "selected_pair"]
    for loop, flag, values in zip(loops, (1, 0), ([100, 150], [100, 100]), strict=True):
        checks = [(ast.unparse(n.args[0]), ast.literal_eval(n.args[1])) for n in ast.walk(loop)
                  if isinstance(n, ast.Call) and ast.unparse(n.func) == "require"]
        require(checks == [(pair[0], flag), (pair[1], flag),
                           ("[read(leaves[widget] + k, 'H') for k in (84, 86)]", values)],
                "selected objects or parameters")
    help_check, = [s.value for s in branch.body if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call) and
                   ast.unparse(s.value.func) == "require" and isinstance(s.value.args[0], ast.ListComp)]
    require(ast.unparse(help_check.args[0]) == "[read(widgets[k] + 12, 'B') for k in (ROOT + 1, HELP[chosen])]"
            and ast.literal_eval(help_check.args[1]) == [0, 1], "help checks")
    summary, = [s.value for s in branch.body if isinstance(s, ast.Assign) and
                ast.unparse(s.targets[0]) == "focus"]
    require(not any(isinstance(n, ast.Call) for n in ast.walk(summary)), "focus summary source")


def selections(color):
    resources = {r["widget"]: r for r in color["resources"]}
    text = {t["widget"] for t in color["original_a32"]["text_cases"]}
    require(len(resources) == len(color["resources"]) == 7 and BASE + 1 not in resources and
            text == {i for i, r in resources.items() if r["type"] != 2}, "resource coverage")
    f = color["focus"]
    require([f[k] for k in ("wrapper_state_offset", "leaf_state_offset", "leaf_parameter_u16_offsets",
                            "help_visibility_field")] == [14, 81, [84, 86], 12], "field offsets")
    counts = [0, 0]
    rows = color["original_a32"]["lifecycle_cases"]
    for row in rows:
        choice = row["chosen"]
        if choice is None:
            require(row["focus"] is None, "missing choice")
            continue
        require(type(choice) is int and choice in (0, 1), "choice index")
        counts[choice] += 1
        ids = [f[k + "_widgets"][choice] for k in ("choice", "caption", "help")]
        require(ids == [BASE + 10 + 4 * choice, BASE + 12 + 4 * choice, BASE + 18 + choice]
                and [resources[w]["type"] for w in ids] == [2, 4, 3], "widget join")
        require(row["focus"] == dict(choice=ids[0], caption=ids[1], help=ids[2],
                                     selected_pair=[100, 150], departed_pair=[100, 100]), "focus summary")
    require(len(rows) == 8 and counts == [3, 4], "trial distribution")
    return {"trials": len(rows), "selected_by_value_0_1": counts, "without_choice": len(rows) - sum(counts),
            "picture_and_caption_comparisons_across_phases": sum(counts) * 2 * 2,
            "fields": ["wrapper+0x0e", "leaf+0x51", "leaf+0x54 (u16)", "leaf+0x56 (u16)"],
            "after_choice_and_reverse": [1, 1, 100, 150], "after_depart": [0, 0, 100, 100],
            "summary": "focus is assembled from expected IDs and pairs. The verifier separately tests memory."}


def pixel_shift(code, data):
    """Join four published widget literals to the ordered calls before the next literal."""
    tree = ast.parse(code)
    menu = data["menu"]
    values = {"CHOICE_WIDGET": menu["choice_widget"], **{r["name"].upper(): r["event"] for r in menu["choices"]}}
    assignments = {ast.unparse(n.targets[0]): ast.literal_eval(n.value) for n in tree.body
                   if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) in ("CHOICE_WIDGET", "(OFF, ON)")}
    require(assignments == {"CHOICE_WIDGET": values["CHOICE_WIDGET"], "(OFF, ON)": (values["OFF"], values["ON"])},
            "Pixel Shift ID bindings")
    loop, = [n for n in ast.walk(tree) if isinstance(n, ast.For) and ast.unparse(n.target) == "(site, value)"
             and "literal_offset(data, site)" in ast.unparse(n)]
    refs = [(a.value, values[b.id] if isinstance(b, ast.Name) else b.value)
            for a, b in (item.elts for item in loop.iter.elts) if 0x3C61D8 <= a.value <= 0x3C6220]
    calls = [a for a, dest in data["branch_checks"] if dest == LOOKUP]
    require([w for _, w in refs] == list(range(0x01306003, 0x01306007)) and len(calls) == 4
            and all(a < c < b for (a, _), c, b in zip(refs, calls, [x[0] for x in refs[1:]] + [0x3C6234])),
            "Pixel Shift call windows")
    return [(w, a, c) for (a, w), c in zip(refs, calls)]


def geometry(color, raw, shift):
    groups = {}
    for name, data, key in (("color", color, "widget"), ("raw", raw, "widget_id")):
        rows = [(r[key], r["setup"], r["setup"] + 8) for r in data["resources"]]
        table = data["screen"]["widget_table"]
        require(all(r["record"] == table + 20 * (r[key] & 0xFFF) for r in data["resources"]), "record stride")
        groups[name] = rows
    groups["pixel_shift"] = shift
    gaps = {}
    for name, rows in groups.items():
        require(len({w for w, _, _ in rows}) == len(rows) >= 2 and
                len({c - w * 24 for w, _, c in rows}) == 1, "lookup call stride")
        gaps[name] = [c - a for _, a, c in rows]
    predicted, = {c - (w - BASE - 1) * 24 for w, _, c in groups["color"]}
    return {"id_load_to_lookup_bytes": gaps, "lookup_stride_per_id": 24,
            "fixture_only_widget": f"0x{BASE + 1:08x}",
            "unverified_predictions": {"record": hex(color["screen"]["widget_table"] + 20),
                "lookup_call": hex(predicted), "id_load_if_observed_gaps_repeat":
                [hex(predicted - n) for n in sorted({gap for group in gaps.values() for gap in group})]},
            "limit": "Extrapolating below the first recorded Color Space ID. No record, type or call verified there."}


def help_model():
    # Relative order: fixture widget, selected help, opposite help. Only two bytes checked.
    states = list(product((0, 1), repeat=3))
    matching = [(s, d) for s, d in product(states, repeat=2) if s[:2] == (0, 1)]
    return {"order": ["fixture", "selected", "opposite"], "fixture_before_open": [1, 0, 0],
            "after_choice_and_reverse": sorted({''.join(map(str, s)) for s, _ in matching}),
            "possible_departure_triples": len({d for _, d in matching}),
            "matching_two_phase_pairs": len(matching),
            "limit": "Binary completions of the comparisons for one trial, not firmware paths or LCD states."}


def analyze():
    files = {p: (ROOT / p).read_bytes() for p in (
        "analysis/color-ui.json", "analysis/ui-resources.json", "analysis/superresolution-menu.json",
        "verify_color_ui.py", "verify_ui_resources.py", "verify_superresolution_menu.py")}
    a, b, c, color_code, raw_code, shift_code = files.values()
    color, raw, shift = map(json.loads, (a, b, c))
    require(all(x["decoded_sha256"] == IMAGE for x in (color, raw, shift)), "recorded image")
    for code in (color_code, raw_code):
        contains(ast.parse(code), "check_edge(data, setup + 8, 0x70A1B8)")
    focus_checks(color_code)
    return {"scope": "Published verifier sources and records only. No new image analysis, A32 or camera run.",
            "recorded_image_sha256": IMAGE, "input_sha256": {k: sha256(v).hexdigest() for k, v in files.items()},
            "checks": selections(color), "help_model": help_model(),
            "lookup": geometry(color, raw, pixel_shift(shift_code, shift))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = json.dumps(analyze(), indent=2) + "\n"
    if args.compare:
        require(report == args.compare.read_text(encoding="utf-8"), "snapshot differs")
    print(report, end="")
