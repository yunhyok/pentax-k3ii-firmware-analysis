"""Compare published Pixel Shift menu, CCA and preparation observations.

No firmware or emulator is loaded. SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import ast
from hashlib import sha256
from itertools import combinations, product
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
ON, OFF, WIDGET = 0x01306005, 0x01306006, 0x01306004
EVENTS = [0, 1, 6, 16, 17, 29]
OFFSETS = ["0x2080", "0x2081", "0x2082"]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def audit(code):
    """Read the harness as syntax. Check the order of selected probes within each block."""
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "require":
            node.args.pop()  # assertion description
    emu, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "emulate"]
    mode, = [n for n in emu.body if isinstance(n, ast.FunctionDef) and n.name == "run_mode"]
    menu, raw = [n for n in emu.body if isinstance(n, ast.For)][-2:]
    check(ast.unparse(mode.args) == "value, subtype=0", "default subtype")
    check(ast.unparse(menu.target) == "(bank, event, initial, commit)", "menu input order")
    check(ast.unparse(raw.target) == "profile_value", "RAW loop")
    trials = [(ast.literal_eval(b), ast.unparse(e), ast.literal_eval(i), ast.literal_eval(c))
              for b, e, i, c in (row.elts for row in menu.iter.elts)]
    check(trials == [(1, "ON", 0, e) for e in EVENTS] + [
        (0, "OFF", 1, 6), (1, "ON", 0, 3), (1, "ON", 0, 15), (1, "CHOICE_WIDGET", 0, 6)],
        "published menu inputs")
    words, = [n.value for n in tree.body if isinstance(n, ast.Assign)
              and ast.unparse(n.targets[0]) == "WORDS"]
    check(0x7B55B4 in ast.literal_eval(words), "published comparison check")

    def ordered(nodes, probes):
        remaining = iter(map(ast.dump, nodes))
        for probe in ast.parse(probes).body:
            check(ast.dump(probe) in remaining, f"missing or reordered probe {ast.unparse(probe)}")

    ordered(mode.body, """
put(command + 0xc, subtype)
run(0x7B5954,0x655344,r0=controller,r1=0,r2=command)
require(get(recipe + 0xEC + 0x97),subtype)
expected = 11 if value == 1 else 5
require(get(job + 0x2084),expected)
require([get(job+i) for i in (0x2080,0x2081,0x2082)], [1,0,int(value==1)])
""")
    ordered(menu.body, """
put(profile+0x23c8,bank,1)
run(0x6D5ED0,r0=ui,r1=event)
require(get(ui+0xE7),selected)
require(run(0x6D5EC4,r0=ui,r1=0x01306001),ON if selected else OFF)
require([get(addr) for addr in primary+shadow],before*2)
run(0x6D5F38,r0=ui,r1=commit,r2=0)
require([get(addr) for addr in primary+shadow],after*2)
require(run(0x6F4D98,r0=GLOBAL),committed)
""")
    ordered(emu.body[emu.body.index(menu)+1:emu.body.index(raw)], """
put(primary[1],2,1)
put(shadow[1],1,1)
require(run(0x6F4D98,r0=GLOBAL),2)
malformed_mode = run_mode(2,subtype=1)
""")
    ordered(raw.body, "put(primary[1],profile_value,1)\nput(shadow[1],profile_value,1)")
    inner = raw.body[-1]
    ordered(inner.body, "require([get(primary[1]),get(shadow[1])],[profile_value]*2)")
    for loop, arg in [(menu, "committed"), (inner, "profile_value")]:
        calls = [ast.unparse(n) for n in ast.walk(loop) if isinstance(n, ast.Call)
                 and ast.unparse(n.func) == "run_mode"]
        check(calls == [f"run_mode({arg})"] and calls[0] in ast.unparse(loop.body[-1]),
              "default subtype at final mode call")


def menu_trials(data):
    m, cfg, num = data["menu"], data["profile_setting"], data["numeric"]
    check(cfg["id"] == 0x98 and cfg["banks_by_active_index"] == list(range(8))
          and cfg["reader_entry"] == 0x6F4D98 and [0x7B55B0, cfg["reader_entry"]] in data["branch_checks"]
          and data["mode_branch"]["compare"] == 0x7B55B4, "reader or comparison")
    check(m["commit_event_codes"] == EVENTS and m["choice_widget"] == WIDGET
          and [(c["key"], c["event"]) for c in m["choices"]] == [(0, OFF), (1, ON)], "menu")
    rows = num["menu_cases"]
    expected = [(1, ON, 0, e) for e in EVENTS] + [
        (0, OFF, 1, 6), (1, ON, 0, 3), (1, ON, 0, 15), (1, WIDGET, 0, 6)]
    check(len(rows) == len(expected), "menu count")
    changes, same, disagreements, observations = {}, [], [], []
    for i, (r, trial) in enumerate(zip(rows, expected), 1):
        bank, event, initial, apply = trial
        selected = int(event == ON)
        stored = selected if apply in EVENTS else initial
        check(r == dict(active_index=bank, bank=bank, initial=initial, event=event,
                        selected=selected, commit_event=apply, stored=stored,
                        job_mode=11 if stored else 5), f"menu trial {i}")
        if selected != initial:
            changes[bank, selected, apply] = stored != initial
        else:
            same.append(i)
        if (r["job_mode"] == 11) != bool(selected):
            disagreements.append(i)
        observations.append((stored, stored, 0, r["job_mode"]))

    raw = num["raw_import_cases"]
    check(len(raw) == 6, "RAW count")
    for r, (value, payload) in zip(raw, product(range(2), range(3))):
        check(r == dict(profile_setting=value, payload_first_byte=payload,
                        recipe_tag=int(payload == 1), job_mode=11 if value else 5), "RAW")
        observations.append((value, value, 0, r["job_mode"]))
    other = num["other_value"]
    check(other == dict(primary=2, mirror=1, subtype=1, job_mode=5), "split control")
    observations.append(tuple(other[k] for k in ("primary", "mirror", "subtype", "job_mode")))
    events = sorted({key[2] for key in changes})
    missing = {f"bank_{bank}_to_{new}": [e for e in events if (bank, new, e) not in changes]
               for bank, new in product(range(2), repeat=2)}
    return {"unchanged_selection_rows_1_based": same, "selection_mode_disagreements_1_based": disagreements,
            "missing_change_trials": missing, "observed_change_cells": len(changes),
            "events_seen_in_both_directions": sorted(set.intersection(*(
                {e for _, new, e in changes if new == direction} for direction in range(2)))),
            "columns": ["primary", "mirror", "subtype", "job_mode"],
            "distinct_menu_raw_other_inputs": [list(x) for x in sorted(set(observations))]}, observations


def hypotheses(observations):
    """Use mode results alone, withholding static branch evidence and direct reader assertions."""
    rules = {"primary_eq_1": lambda a, b: a == 1, "mirror_eq_1": lambda a, b: b == 1,
             "primary_nonzero": lambda a, b: a != 0}

    def predictions(a, b, subtype):
        return {name + ("_and_subtype_0" if gate else ""):
                11 if test(a, b) and (not gate or subtype == 0) else 5
                for name, test in rules.items() for gate in (False, True)}

    candidates = set(predictions(0, 0, 0))
    for a, b, s, mode in observations:
        candidates &= {k for k, v in predictions(a, b, s).items() if v == mode}
    remaining = sorted(set(product(range(3), range(2), range(2))) -
                       {(a, b, s) for a, b, s, _ in observations})
    by_input = {x: predictions(*x) for x in remaining}
    for count in range(len(remaining) + 1):
        designs = []
        for probes in combinations(remaining, count):
            vectors = {k: [by_input[x][k] for x in probes] for k in sorted(candidates)}
            if len({tuple(v) for v in vectors.values()}) == len(candidates):
                designs.append({"inputs": list(map(list, probes)), "predictions": vectors})
        if designs:
            return {"scope": "Mode outputs only. Hypothetical fixed probes, not executions.",
                    "input_order": ["primary", "mirror", "subtype"],
                    "input_domains": [[0, 1, 2], [0, 1], [0, 1]],
                    "minimum_probes": count, "minimum_sets": len(designs),
                    "example": min(designs, key=lambda d: sum(b != 1 for _, b, _ in d["inputs"]))}
    raise ValueError("indistinguishable models")


def prepare(policy, capture, kinds):
    rows = policy["replay"]["bounded_prepare_gate_cases"]
    check([r["job_kind"] for r in rows] == list(range(12)), "policy kinds")
    flags = [r["native_flags_2080_2081_2082"] for r in rows]
    for k, r in enumerate(rows):
        check(flags[k] == [int(k in (5, 7, 8, 11)), int(k in (7, 8)), int(k == 11)]
              and r["policy_block_skipped"] == bool(flags[k][0])
              and r["gate_boundary"] == (0x655400 if flags[k][0] else 0x655380), "gate")
    prefix = capture["replay"]["prefix_cases"]
    check(len(prefix) == 21, "capture prefix count")
    for r in prefix:
        k = r["inputs"][-1]
        check(k == r["outputs"][-1] and r["end_file_offset"] == rows[k]["gate_boundary"],
              "capture boundary")
    returned = capture["replay"]["whole_prepare"]["returned_cases"]
    check([r["job_kind"] for r in returned] == [0, 6, 11], "full returns")

    def smallest(k, domain):
        for size in range(4):
            for cols in combinations(range(3), size):
                if all(any(flags[j][i] != flags[k][i] for i in cols) for j in domain if j != k):
                    return [OFFSETS[i] for i in cols]

    return {str(k): {"flags": flags[k], "gate_boundary": hex(rows[k]["gate_boundary"]),
                     "prefix_rows_1_based": [i for i, r in enumerate(prefix, 1) if r["inputs"][-1] == k],
                     "full_return_rows_1_based": [i for i, r in enumerate(returned, 1) if r["job_kind"] == k],
                     "minimum_flags_menu_kinds": smallest(k, kinds),
                     "minimum_flags_kinds_0_to_11": smallest(k, range(12))}
            for k in sorted(kinds)}


def analyze():
    paths = ["verify_superresolution_menu.py", "verify_pixel_policy.py", "verify_capture_prepare.py",
             "analysis/superresolution-menu.json", "analysis/pixel-policy.json", "analysis/capture-prepare.json"]
    files = {p: (ROOT / p).read_bytes() for p in paths}
    audit(files[paths[0]].decode())
    menu, policy, capture = [json.loads(files[p]) for p in paths[3:]]
    check(all(d["decoded_sha256"] == IMAGE for d in (menu, policy, capture)), "record identity")
    trials, observations = menu_trials(menu)
    return {"scope": "Published records only. Preparation fixtures are separate executions joined by kind.",
            "recorded_image_sha256": IMAGE, "input_sha256": {p: sha256(v).hexdigest() for p, v in files.items()},
            "trials": trials, "mode_only": hypotheses(observations),
            "preparation": prepare(policy, capture, {row[-1] for row in observations})}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = json.dumps(analyze(), indent=2) + "\n"
    if args.compare:
        check(report.encode() == args.compare.read_bytes(), "snapshot differs")
    print(report, end="")
