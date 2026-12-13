"""Compare the public Color Space and RAW menu probes without a firmware image.

SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import ast
from hashlib import sha256
from itertools import combinations_with_replacement, combinations
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
PHASES = ["open", "reverse on open", "choose", "reverse after choice", "depart"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def statements(tree, expected):
    nodes = {ast.dump(n) for n in ast.walk(tree)}
    require(all(ast.dump(n) in nodes for n in ast.parse(expected).body), "callback or input changed")


def audit_color(code):
    tree = ast.parse(code)
    statements(tree, """
ROOT = 0x01913000
CHOICES = (ROOT + 10, ROOT + 14)
widgets = {ROOT: 0x10060000, ROOT + 1: 0x10060400}
if address == callbacks + 8:
    notifications.append([reg("r1"), reg("r3")])
elif address == BASE + 0x708774:
    require(reg("r0"), widgets[ROOT], "root focus request widget")
    root_requests.append([reg("r1"), reg("r2")])
for address in (callbacks + 4, callbacks + 8, BASE + 0x708774, BASE + 0x6D5A38):
    hook(address, side_effect)
memory_writes.append((address, size, value))
vm.hook_add(uc.UC_HOOK_MEM_WRITE, written, begin=profile, end=profile + 0x23FF)
vm.hook_add(uc.UC_HOOK_MEM_WRITE, written, begin=mirror, end=mirror + 0x23FF)
""")
    edges, = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
              and ast.unparse(n.targets[0]) == "CALLS"]
    require((0x438240, 0x708774) in edges, "static request call")
    loop, = [n for n in ast.walk(tree) if isinstance(n, ast.For) and ast.unparse(n.iter) == "cases"]
    vm, = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "vm"]
    require(vm.lineno < loop.lineno and ast.unparse(vm.value.func) == "uc.Uc", "VM lifetime")
    branch, = [n for n in loop.body if isinstance(n, ast.If) and ast.unparse(n.test) == "chosen is not None"]
    statements(branch, "selected = CHOICES[chosen]")
    statements(loop, """
addresses = [profile + 0x14 + BANK_BYTE + STRIDE * bank, mirror + BANK_BYTE + STRIDE * bank]
""")
    # Preserve the conditional scope as well as the order of every reset, run and log check.
    logs = {"root_requests", "notifications", "memory_writes"}
    probes = []
    for call in sorted((n for n in ast.walk(loop) if isinstance(n, ast.Call)), key=lambda n: n.lineno):
        name = ast.unparse(call.func)
        if name == "require" and ast.unparse(call.args[0]) in logs:
            probe = ast.unparse(call.args[0]) + " == " + ast.unparse(call.args[1])
        elif name == "run" or name.split(".")[0] in logs:
            probe = ast.unparse(call)
        else:
            continue
        probes.append((branch.lineno < call.lineno <= branch.end_lineno, probe))
    open_call = f"run({0x43795C}, screen, end={0x43799C})"
    reverse = f"run({0x6D5EC4}, screen, 0)"
    stores = "memory_writes == [(address, 1, final) for address in addresses] if commit else []"
    before = ["memory_writes.clear()", "notifications.clear()", "root_requests.clear()", open_call, reverse]
    selection = [f"run({0x6D5ED0}, screen, selected)", reverse, f"run({0x6D5EDC}, screen, selected)",
                 "root_requests == [[1, selected], [0, 0]]"]
    after = ["memory_writes == []", f"run({0x6D5F38}, screen, action, 0)",
             "notifications == [[notice, action]]", stores, reverse, open_call, stores]
    require(probes == [(inside, p) for inside, items in ((False, before), (True, selection), (False, after))
                       for p in items], "log window or dispatch changed")
    cases, = [ast.literal_eval(n.value) for n in ast.walk(tree)
              if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "cases"]
    return cases


def phase_model():
    pairs = list(combinations_with_replacement(range(len(PHASES)), 2))
    boundaries = range(len(PHASES) - 1)
    counts = []
    for size in range(len(PHASES)):
        for cuts in combinations(boundaries, size):
            signatures = {tuple(sum(p <= cut for p in pair) for cut in cuts) for pair in pairs}
            counts.append((size, len(signatures)))
    return {"phases": PHASES, "ordered_pairs_allowing_same_phase": len(pairs),
            "distinct_pairs_by_fixed_intermediate_count_checks":
                [max(n for k, n in counts if k == i) for i in range(len(PHASES))]}


def notice_model(initial, final):
    """States in the gaps around the ordered live and mirror writes."""
    return [(initial, initial), (final, initial), (final, final)]


def common_inputs(rows):
    # A deterministic prefix can emit only the common prefix of the two checked logs.
    actions, choices = [], []
    for a, b in combinations(rows, 2):
        if (a["active_index"], a["initial"]) != (b["active_index"], b["initial"]):
            continue
        pair = [a["case"], b["case"]]
        if a["chosen"] == b["chosen"] and a["action"] != b["action"]:
            actions.append(pair)
        elif a["chosen"] is not None and b["chosen"] is not None and a["chosen"] != b["chosen"]:
            choices.append(pair)
    return {"assumption": "Equal relevant state and deterministic execution before the differing input. "
                          "VM reused, so equality of all relevant state is not established.",
            "no_notice_before_action_if_assumed": actions,
            "no_request_before_choice_if_assumed": choices}


def color_trials(data, cases):
    rows = data["original_a32"]["lifecycle_cases"]
    choices = data["focus"]["choice_widgets"]
    require(choices == [0x0191300A, 0x0191300E], "choice IDs")
    changed, repeated, cancelled = [], [], []
    orders = {}
    counts = [0, 0]
    for r, case in zip(rows, cases, strict=True):
        name, index, initial, chosen, action, commit, notice = case
        require([r[k] for k in ("case", "active_index", "initial", "chosen", "action", "notify")]
                == [name, index, initial, chosen, action, notice], "case inputs or notice")
        if chosen is None:
            require(r["focus"] is None, "unselected trial")
        else:
            require(r["focus"]["choice"] == choices[chosen], "request target")
            counts[chosen] += 1
        final = chosen if commit and chosen is not None else initial
        require((r["saved"], r["live_byte_writes"], r["mirror_byte_writes"]) ==
                (final, int(commit), int(commit)), "write comparisons")
        # Project only onto the checked requests and writes. Insert one notification.
        chain = ("AB" if chosen is not None else "") + ("LM" if commit else "")
        if chain not in orders:
            orders[chain] = [chain[:i] + "N" + chain[i:] for i in range(len(chain) + 1)]
        if not commit:
            cancelled.append(name)
        elif len(set(notice_model(initial, final))) == 3:
            changed.append(name)
        else:
            repeated.append(name)
    require(len(rows) == 8 and sum(counts) == 7, "trial coverage")
    return {"conditional_prefix": common_inputs(rows), "root_r0_fixture": "0x10060000", "checked_r1_r2_by_choice": [
                {"trials": n, "requests": [[1, f"0x{w:08x}"], [0, 0]]} for n, w in zip(counts, choices)],
            "request_count_checked": sum(counts) * 2, "no_request_count_check": len(rows) - sum(counts),
            "depart_selected": sum(counts), "depart_selected_different_from_initial":
                sum(r["chosen"] is not None and r["chosen"] != r["initial"] for r in rows),
            "notice_r1_r3": ["notify", "action"], "notice_checked_through": "action",
            "write_order": ["live", "mirror"], "static_request_call": "0x438240",
            "projection_key": "A and B are the two checked requests, L live, M mirror, N notice",
            "orders_permitted_by_log_comparisons": orders, "distinguishable_by_value_pair": changed,
            "indistinguishable_by_value_pair": repeated, "no_writes": cancelled}


def raw_trials(code, data):
    tree = ast.parse(code)
    statements(tree, """
ITEM, PEF, DNG = (0x0150000A, 0x01500043, 0x01500044)
run(0x6D5ED0, screen, chosen)
departed = PEF if chosen == DNG else DNG
run(0x6D5EDC, screen, departed)
for offset in REFRESH_STUBS:
    hook(BASE + offset, side_effect)
""")
    stubs, = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
              and ast.unparse(n.targets[0]) == "REFRESH_STUBS"]
    callback, = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "side_effect"]
    statements(callback, 'reg("pc", reg("lr"))')
    require(list(stubs) == data["original_a32"]["ui_refresh_stubs"] and 0x708774 in stubs
            and len(callback.body) == 2 and ast.unparse(callback.body[0].test) == "address == callbacks + 4"
            and not callback.body[0].orelse, "RAW refresh boundary")
    mapping = {r["label"]: r["widget_id"] for r in data["resources"]}
    ids = [mapping["PEF"], mapping["DNG"]]
    require(ids == [0x01500043, 0x01500044] and
            [data["screen"][key] for key in ("pef_value", "dng_value")] == [0, 1], "RAW IDs")
    rows = data["original_a32"]["event_cases"]
    for row in rows:
        require(row["departed_widget"] == ids[row["initial"]] and
                row["selected_widget"] == ids[1 - row["initial"]], "RAW departure")
    require(len(rows) == 12, "RAW trial coverage")
    return {"depart_opposite": len(rows), "depart_initial": len(rows),
            "root_service_hook": "0x708774", "request_arguments_recorded": False}


def analyze():
    files = {p: (ROOT / p).read_bytes() for p in ("analysis/color-ui.json", "analysis/ui-resources.json",
                                                 "verify_color_ui.py", "verify_ui_resources.py")}
    a, b, color_code, raw_code = files.values()
    color, raw = json.loads(a), json.loads(b)
    require(color["decoded_sha256"] == raw["decoded_sha256"] == IMAGE, "record identity")
    return {"scope": "Published comparisons only. No image analysis, A32 replay or device test.",
            "recorded_image_sha256": IMAGE, "input_sha256": {k: sha256(v).hexdigest() for k, v in files.items()},
            "color": color_trials(color, audit_color(color_code)), "raw": raw_trials(raw_code, raw),
            "request_model": phase_model(),
            "notice_model": {"gaps": ["before live", "between writes", "after mirror"],
                "write_counts": [0, 1, 2], "live_mirror_by_transition": {
                    f"{a}->{b}": [list(pair) for pair in notice_model(a, b)] for a in range(2) for b in range(2)}},
            "limit": "Models describe log comparisons, not reachable code paths. No per-call request counts "
                     "or common timestamps for requests, notifications and writes were published."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = json.dumps(analyze(), indent=2) + "\n"
    if args.compare:
        require(report == args.compare.read_text(encoding="utf-8"), "snapshot differs")
    print(report, end="")
