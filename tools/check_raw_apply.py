"""Distinguish RAW menu inputs, observed setter calls and reverse lookups.

Read the published verifier as syntax. Never load firmware or run its code.
SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import ast
from collections import defaultdict
from hashlib import sha256
from itertools import combinations, combinations_with_replacement, product
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
ITEM = 0x0150000A
WIDGETS = (0x01500043, 0x01500044)
EVENTS = (0, 1, 6, 16, 17, 29, 32)
BANKS = (0, 0, 2, 3, 4, 5, 6, 7)


def check(ok, label):
    if not ok:
        raise ValueError(label)


def audit(code):
    """Check the order of probes, ignoring only assertion descriptions."""
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "require":
            check(len(node.args) == 3, "assertion arguments")
            node.args.pop()
    emu, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "emulate"]
    loop, = [n for n in emu.body if isinstance(n, ast.For) and ast.unparse(n.iter) == "cases"]
    i = emu.body.index(loop)
    for code_block, expected in [
        (tree.body, """
ITEM, PEF, DNG = (0x0150000A, 0x01500043, 0x01500044)
SETTING, STRIDE = (0x97,1048)
BANKS = (0,0,2,3,4,5,6,7)
COMMIT = (0,1,6,16,17,29,32)
"""),
        (emu.body[:i], """
def record_store(_vm, _address, _size, _user):
    stores.append(tuple(reg(f"r{i}") for i in range(4)))
hook(BASE + 0x6FE52C, record_store)
cases = [(1,0,DNG,ITEM,event) for event in COMMIT]
cases += [(0,1,PEF,ITEM,6),(2,1,PEF,ITEM,32),(2,1,PEF,ITEM,3),
          (1,0,DNG,ITEM,15),(1,0,DNG,ITEM+1,6)]
"""),
    ]:
        nodes = [ast.dump(n) for n in code_block]
        check(all(ast.dump(n) in nodes for n in ast.parse(expected).body), "fixture or observer")
    check(ast.unparse(loop.target) == "(index, initial, chosen, apply_item, event)", "trial fields")
    probes = ast.parse("""
expected = check_bank(index, initial)
stores.clear()
run(0x6D5ED0, screen, chosen)
require(read(screen+0xD4), chosen)
pending = int(chosen == DNG)
require(read(screen+0xF9, "B"), pending)
require(config_bytes(), [expected, expected])
departed = PEF if chosen == DNG else DNG
run(0x6D5EDC, screen, departed)
require(read(screen+0xF9,"B"), pending)
run(0x6D5F00, screen, apply_item, event)
committed = apply_item == ITEM and event in COMMIT
final = pending if committed else initial
final_pending = final if apply_item == ITEM else pending
require([read(screen+i,"B") for i in (0xF4,0xF9)], [final, final_pending])
expected[BANKS[index]] = final
require(config_bytes(), [expected, expected])
require(stores, [(base, SETTING, final, BANKS[index]) for base in (cfg+0x14,mirror)] if committed else [])
require(run(0x6D5EC4, screen, ITEM), DNG if final else PEF)
check_bank(2,2)
require(run(0x6D5EC4,screen,ITEM),0)
""").body
    observed = loop.body[:-1] + emu.body[i+1:i+3]
    check([ast.dump(n) for n in observed] == [ast.dump(n) for n in probes], "probe sequence")
    helpers = {n.name: n for n in emu.body if isinstance(n, ast.FunctionDef)}
    for expected in ast.parse("""
def config_bytes():
    offset = 0x588 + SETTING
    return [list(read(base+offset+STRIDE*i, "B") for i in range(8)) for base in (cfg+0x14,mirror)]
def check_bank(index, initial):
    values = [0xA5]*8
    values[BANKS[index]] = initial
    write(cfg+0x23C8, index, "B")
    for base in (cfg+0x14,mirror):
        for i,value in enumerate(values):
            write(base+0x588+SETTING+STRIDE*i, value, "B")
    run(0x3E35F0, end=0x3E3620, r4=screen)
    require([read(screen+i,"B") for i in (0xF4,0xF9)], [initial,initial])
    return values
""").body:
        check(ast.dump(helpers.get(expected.name, ast.Pass())) == ast.dump(expected), "bank fixtures")


def trial_inputs():
    # Expected order in the public fixture. The event list alone is not a decision rule.
    return [(1, 0, ITEM, e) for e in EVENTS] + [
        (0, 1, ITEM, 6), (2, 1, ITEM, 32), (2, 1, ITEM, 3),
        (1, 0, ITEM, 15), (1, 0, ITEM + 1, 6)]


def compare(data):
    s, cfg, log = data["screen"], data["configuration"], data["original_a32"]
    check([s[k] for k in ("cached_choice_offset", "pending_choice_offset")] == [0xF4, 0xF9], "fields")
    check(data["decoded_sha256"] == IMAGE and cfg["id"] == 0x97 and
          cfg["banks_by_active_index"] == list(BANKS), "record or banks")
    check(s["item_id"] == ITEM and s["commit_events"] == list(EVENTS) and
          (s["pef_value"], s["dng_value"]) == (0, 1), "screen")
    ids = {r["label"]: r["widget_id"] for r in data["resources"]}
    check((ids["PEF"], ids["DNG"]) == WIDGETS, "widget labels")
    check((log["invalid_reverse_value"], log["invalid_reverse_widget"]) == (2, 0), "invalid probe")
    trials = list(zip(log["event_cases"], trial_inputs(), strict=True))
    groups, candidates = defaultdict(list), defaultdict(list)
    matched, commit_ids, quiet = [], [], []
    for n, (r, (index, initial, item, event)) in enumerate(trials, 1):
        chosen = 1 - initial
        inputs = (index, BANKS[index], initial, WIDGETS[chosen], WIDGETS[initial], item, event)
        keys = ("active_index", "storage_bank", "initial", "selected_widget",
                "departed_widget", "apply_item", "apply_event")
        check(tuple(r[k] for k in keys) == inputs, "trial inputs")
        commit = item == ITEM and event in EVENTS
        final = chosen if commit else initial
        pending = final if item == ITEM else chosen
        check(r["profile_committed"] is commit and (r["stored_value"], r["pending_after"]) ==
              (final, pending), "recorded comparisons")
        (commit_ids if commit else quiet).append(n)
        groups[inputs[:5]].append(n)
        # Compare simple rules using the state checked immediately before the query.
        for source, value in dict(initial=initial, departed=WIDGETS.index(r["departed_widget"]),
                                  selected=chosen, pending=pending, cached=final,
                                  live=r["stored_value"], mirror=r["stored_value"]).items():
            if WIDGETS[value] != WIDGETS[final]:
                candidates[source].append(n)
            else:
                candidates.setdefault(source, [])
    controls = {}
    for group in groups.values():
        for a, b in combinations(group, 2):
            x, y = trials[a-1][1], trials[b-1][1]
            if x[3] == y[3] and x[2] != y[2]:
                matched.append([a, b])
        for n in group:
            if n in commit_ids:
                controls[str(n)] = sorted(set(group) & set(quiet))
    return {"row_ids": "1-based original_a32.event_cases", "commits": commit_ids,
            "no_setter_entry": quiet, "pairs_differing_only_in_apply_item": matched,
            "same_inputs_before_apply": list(groups.values()),
            "noncommitting_controls_by_commit": controls,
            "without_matching_control": [int(k) for k, v in controls.items() if not v],
            "assumption": "A quiet control excludes earlier setter entries only for equal relevant "
                          "pre-apply state and deterministic execution. The VM was reused.",
            "reverse_query_item": f"0x{ITEM:08x}",
            "reverse_widget_by_value": {str(k): f"0x{v:08x}" for k, v in enumerate((*WIDGETS, 0))},
            "low_bit_prediction_for_2": f"0x{WIDGETS[log['invalid_reverse_value'] & 1]:08x}",
            "reverse_disagreements": dict(candidates)}


def models():
    # Both calls are ordered. Under a stronger model each entry writes its own byte
    # synchronously once and no other code modifies these bytes.
    slots = ["choose", "depart", "apply"]
    pairs = list(combinations_with_replacement(slots, 2))
    after = {a: [] for a in range(3)}
    for pair in pairs:
        if "choose" not in pair:
            after[pair.count("depart")].append(pair)
    # Can a fixed source be distinguished by comparing the widget result?
    tests = list(product(range(2), repeat=3))
    discriminators = []
    for first, second in combinations(tests, 2):
        if len(set(zip(first, second))) == 3:
            discriminators.append([list(first), list(second)])
    return {"checked_entry_order": ["live", "mirror"], "slots": slots,
            "pairs_from_cumulative_log_alone": len(pairs),
            "if_each_call_writes_its_byte_synchronously_once_and_exclusively":
                {str(k): [list(p) for p in v] for k, v in after.items()},
            "key": "Cumulative entry count immediately after departure (not recorded).",
            "binary_controls": {"order": ["cached", "live", "mirror"],
                "max_distinct_sources_in_one_test": max(len(set(t)) for t in tests),
                "separating_unordered_pairs": len(discriminators), "example": discriminators[0],
                "limit": "Hypothetical independent inputs and one fixed source; not a replay."}}


def analyze():
    files = {p: (ROOT / p).read_bytes() for p in ["verify_ui_resources.py", "analysis/ui-resources.json"]}
    code, data = files.values()
    audit(code)
    return {"scope": "Public assertions and records. No new firmware analysis, replay or device test.",
            "recorded_image_sha256": IMAGE, "input_sha256": {p: sha256(v).hexdigest() for p, v in files.items()},
            "trials": compare(json.loads(data)), "models": models()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = json.dumps(analyze(), indent=2) + "\n"
    if args.compare:
        check(report.encode() == args.compare.read_bytes(), "snapshot differs")
    print(report, end="")
