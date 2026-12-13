"""Audit K-3 II screen-request evidence and design discriminating copy controls.

This reads two published JSON files and parses their Python harnesses. It does
not load firmware, execute either harness or simulate the camera task loop.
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
FIELDS = {"target": [4, 1], "source": [5, 1], "kind": [6, 1], "action": [8, 4],
          "arg_byte": [12, 1], "arg0": [16, 4], "arg1": [20, 4]}
CLEAR = dict.fromkeys(FIELDS, 0) | {"kind": 0x17}
REGULAR, HIGH = 0x800, 0x80000000
MASKS = (REGULAR, HIGH, REGULAR | HIGH)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def function(source, name):
    node, = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == name]
    return node.body


def loop(body, target):
    node, = [s for s in body if isinstance(s, ast.For) and ast.unparse(s.target) == target]
    return node


def check_calls(body, names, expected):
    """Match the ordered standalone fixture calls of interest, ignoring formatting."""
    actual = [s for s in body if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call)
              and ast.unparse(s.value.func) in names]
    require([ast.dump(s) for s in actual] == [ast.dump(s) for s in ast.parse(expected).body],
            f"fixture call sequence for {names}")


def assertions(nodes):
    """First two arguments of the boundary checks, independent of the diagnostic labels."""
    return [(ast.unparse(n.args[0]), ast.unparse(n.args[1])) for s in nodes for n in ast.walk(s)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "require"]


def check_harness(source, data):
    """Recover boundaries and fixture-only inputs omitted from the recorded case rows."""
    body = function(source, "replay_dispatch")
    observer, = [s for s in body if isinstance(s, ast.FunctionDef) and s.name == "observe"]
    watched, = [n for n in ast.walk(observer) if isinstance(n, ast.If) and
                ast.dump(n.test) == ast.dump(ast.parse(
                    "pc in (BASE + 0x2F8A84, BASE + 0x2F915C)", mode="eval").body)]
    require(assertions(watched.body) == [("reg('r0')", "app"), ("reg('r1')", "active"),
                                         ("fields(active)", "expected_fields")], "transition observations")
    parent = loop(body, "target")
    direct = loop(body, "(kind, action, accept)")
    controls = loop(body, "flags")
    require(ast.literal_eval(parent.iter) ==
            tuple(r["initial_target"] for r in data["parent_notification_cases"]), "notification order")
    check_calls(parent.body, {"fill_record", "notify"}, """
fill_record(pending, 0xA5, target)
notify()
""")
    between = body[body.index(parent) + 1:body.index(direct)]
    check_calls(between, {"run", "write", "notify", "fill_record"}, """
write(app + 0xE5, 0xFF, 1)
write(app + 0xE6, 0xFF, 1)
write(stack + 0xC, wakes[-1])
run(0x30A4F8, 0x30A550, r4=app)
write(app + 0x56, 0xA5, 1)
run(0x308C40, 0x308C44, r0=app, r4=0)
run(0x30A3A8, 0x30A3B0, r4=app)
write(stack + 0xC, 8)
run(0x30A744, 0x30A758, r4=app)
run(0x30AA38, 0x712828, r4=app, r0=0x800)
write(app + 0x58, 1, 1)
write(stack + 0xC, 0x10)
run(0x30A714, 0x30A730, r4=app, r9=0)
run(0x3099A0, 0x309CAC, r0=app, r1=active)
""")
    require(("fields(pending)", "expected_fields") in assertions(parent.body) and
            assertions(between).count(("fields(active)", "expected_fields")) == 2 and
            ("lookups", "[]") in assertions(between), "record and rejection checks")
    require(ast.literal_eval(direct.iter) == tuple((r["kind"], r["action"], r["changed"])
            for r in data["direct_occupied_queue_cases"]), "direct observations")
    check_calls(direct.body, {"run", "fill_record"}, """
fill_record(pending, 0xA5, 0x55)
run(0x30B904, r0=app, r1=DETAIL_ID, r2=kind, r3=action)
""")
    other = body[body.index(direct) + 1:body.index(controls)]
    check_calls(other, {"run", "fill_record", "notify", "write"}, """
fill_record(pending, 0xA5, 0)
notify()
write(stack + 0xC, 0)
run(0x30A4F8, 0x30A550, r4=app)
run(0x30AA38, 0x30AA70, r4=app, r0=0)
write(active + 4, DETAIL_ID, 1)
write(alternate + 4, 0x55, 1)
run(0x30AA38, 0x3099A0, r4=app, r0=0x800)
""")
    trial_start, = [i for i, s in enumerate(other) if isinstance(s, ast.Expr) and
                    isinstance(s.value, ast.Call) and ast.unparse(s.value.func) == "calls.clear"]
    trial = other[trial_start:]
    require(("fields(record)", "CLEARED_RECORD") in assertions(other[:trial_start]) and
            assertions(trial) == [("calls", "[]"), ("(reg('r0'), reg('r1'))", "(app, alternate)")],
            "alternate check only observes the selected pointer")
    require(ast.literal_eval(controls.iter) == MASKS, "copy masks")
    check_calls(controls.body, {"run", "fill_record", "write"}, """
fill_record(pending, 0xA5, 0x55)
run(0x30B904, r0=app, r1=DETAIL_ID, r2=1, r3=0xB)
write(stack + 0xC, flags)
run(0x30A4F8, 0x30A550, r4=app)
""")
    for trial in (direct, controls):
        args = loop(trial.body, "(off, arg)")
        require(ast.literal_eval(args.iter) == ((0, 0x33), (4, 0x11223344), (8, 0x55667788)),
                "occupied writer arguments")
        check_calls(args.body, {"write"}, "write(stack + off, arg)")
    check_calls(loop(controls.body, "(key, (off, width))").body, {"write"},
                "write(high + off, high_fields[key], width)")
    # These two dictionaries are fixture edits, not dynamic inputs from a second producer.
    edits = {s.targets[0].id: ast.literal_eval(s.value.right) for s in other
             if isinstance(s, ast.Assign) and isinstance(s.targets[0], ast.Name)
             and s.targets[0].id in ("rich", "high_fields")}
    return edits["rich"], edits["high_fields"]


def transitions(d):
    busy, empty = d["parent_notification_cases"]
    rejected, copy = d["connected_cache_zero_rejection"], d["task_copy_reset"]
    require(rejected["path"] == d["notification_path"][:-1] and rejected["cached"] == 0 and
            d["notification_path"][-2:] == [0x2FB408, 0x30B904] and rejected["pending_unchanged"],
            "parent filter boundary")
    expected = CLEAR | {"target": 0xB4, "source": 0x42, "kind": 1, "action": 0x1D}
    require(busy["initial_target"] == busy["pending"]["target"] == 0x55 and busy["pending_unchanged"]
            and empty["initial_target"] == 0 and not empty["pending_unchanged"]
            and empty["pending"] == copy["active"] == expected and copy["pending_after"] == CLEAR
            and empty["wake_flags"][-1] == copy["injected_wake"] == REGULAR, "parent to typed copy")
    accepted, denied = d["allocation_boundary"], d["wake_0x10_rejection"]
    common = denied["path"]
    require(common == [0x3099A0, 0x2F8A84, 0x2F915C] and
            accepted["path"] == common + [0x6DA238, 0x6DA238, 0x6D9E7C] and
            accepted["registry_ids"] == [expected["source"], expected["target"]] and
            accepted["acceptance_return"] == 1 and accepted["injected_task_flags"] == REGULAR and
            accepted["entry"] == 0x712828 and d["task_slices"]["dispatch_entry"] == 0x30AA38 and
            d["wake_8_acceptance"] == {"injected_wake": 8, "app_0x56": 1} and
            [denied[k] for k in ("injected_wake", "app_0x56", "app_0x58", "acceptance_return",
                                 "end_exclusive")] == [16, 0, 0, 0, 0x309CAC], "transition controls")
    require(d["no_wake"] == {"injected_wake": 0, "pending_preserved": True,
                             "active_records_cleared": True, "transition_entered": False} and
            d["alternate_priority"] == {"injected_flags": REGULAR, "selected_record_offset": 0x98},
            "alternate selection")
    return {
        "parent_record_after_empty_slot": expected,
        "shared_observed_calls": list(map(hex, common)),
        "accepted": {"start": "0x30aa38", "r0": "0x800", "after_wake": "0x8",
                     "lookup_order": list(map(hex, accepted["registry_ids"])),
                     "stop_before": hex(accepted["entry"]), "requested_bytes": accepted["requested_bytes"]},
        "denied": {"start": "0x3099a0", "r1": "active", "after_wake": "0x10",
                   "app_0x58_prepared": 1, "cleared_offsets": ["0x56", "0x58"],
                   "stop_before": hex(denied["end_exclusive"])},
        "alternate_trial": {"after_no_wake_slice": ["0x30aa38", "0x30aa70"],
                            "target_writes": {"active": "0xb4", "alternate": "0x55"},
                            "other_fields_rechecked": False, "selected_offset": "0x98",
                            "stop_before": "0x3099a0"},
    }


def occupied(rows):
    values = {(r["kind"], r["action"]): r["changed"] for r in rows}
    grid = set(product({k for k, _ in values}, {a for _, a in values}))
    require(len(rows) == len(values) == 5 and grid - values.keys() == {(2, 0x1D)} and
            {key for key, v in values.items() if v} == {(1, 0xB), (1, 0x2E)}, "occupied grid")
    return [{"kind": k, "action": hex(a), "changed": values.get((k, a))}
            for k, a in sorted(grid)]


def components(record):
    require(record.keys() == FIELDS.keys(), "typed record keys")
    return {offset + i: b for field, (offset, size) in FIELDS.items()
            for i, b in enumerate(record[field].to_bytes(size, "little"))}


def ambiguity(a, b):
    """An independent choice between corresponding fields (or bytes) from two inputs."""
    left, right = components(a), components(b)
    shared = [f for f in FIELDS if a[f] == b[f]]
    offsets = [hex(i) for i in left if left[i] == right[i]]
    return {"equal_fields": shared, "equal_byte_offsets": offsets,
            "compatible_field_choices": 2 ** len(shared), "compatible_byte_choices": 2 ** len(offsets)}


def copy_controls(d, parent, edits):
    a = parent | edits[0]
    b = a | edits[1]
    require(d["record_fields"] == FIELDS and
            a == parent | {"action": 0xB, "arg_byte": 0x33, "arg0": 0x11223344, "arg1": 0x55667788}
            and b == a | {"target": 0x77, "kind": 2, "arg0": 0x99AABBCC}, "copy fixture records")
    rows = d["nonzero_typed_copy_controls"]
    require(tuple(r["wake"] for r in rows) == MASKS, "recorded copy controls")
    destinations = {}
    for r in rows:
        observed = [r[k] for k in ("active", "secondary", "pending", "high_pending")]
        # Check both outputs and the slots left behind. Equal before/after values
        # are evidence of equality, not a trace of the underlying memory accesses.
        if observed == [a, CLEAR, CLEAR, b]:
            origin, output = "pending", "active"
        elif observed == [CLEAR, b, a, CLEAR]:
            origin, output = "high_pending", "secondary"
        else:
            raise ValueError("copy outputs or retained records")
        destinations[hex(r["wake"])] = {"matches": origin, "output": output}
    return {
        "occupied_writer": {"kind": a["kind"], "action": hex(a["action"])},
        "manual_high_fields_different_from_writer": [f for f in FIELDS if a[f] != b[f]],
        "outputs_by_mask": destinations, "stop_before": hex(d["task_slices"]["copy_reset"][1]),
    }, a, b


def design(a, b):
    # Keep the regular producer untouched. Only the manually prepared input changes.
    altered = b | {"source": 0x55, "action": 0x2E, "arg_byte": 0xCC, "arg1": 0xAABBCCDD}
    full = altered | {"action": 0xA1B2C32E}
    observed = ambiguity(a, b)
    return {
        "assumption": "For each mask, the populated output copies each named field (or each "
                      "payload byte) from the same position in one of the two pending records. "
                      "Choices stay fixed when test values change. No padding, resets or other sources.",
        "per_mask_observed_values": observed,
        "minimum_changes_to_second_input_for_full_separation": {
            "fields": len(observed["equal_fields"]), "bytes": len(observed["equal_byte_offsets"])},
        "unexecuted_high_input_edits": [
            {"changes_vs_recorded": {f: hex(x[f]) for f in FIELDS if x[f] != b[f]},
             "changed_bytes": sum(v != components(b)[i] for i, v in components(x).items()),
             **ambiguity(a, x)} for x in (altered, full)
        ],
    }


def color_comparison(ui, color, source):
    mapping = ui["static"]["ui_mapping"]
    alloc = ui["replay"]["dispatch"]["allocation_boundary"]
    route, screen = color["original_a32"]["parent_route"], color["screen"]
    require(mapping["parent_widget"] == route["widget"] and
            mapping["category_row_offset"] == screen["category_row"] and
            mapping["detail_id"] == screen["detail_id"] == route["notified_detail_id"] ==
            alloc["registry_ids"][-1] and route["registry_slot"] == 4 * screen["detail_id"],
            "independent screen mapping")
    ranges = {f"{r['start']:#x}..{r['end_exclusive']:#x}": r["sha256"]
              for r in ui["static"]["range_sha256"]}
    shared = ranges.keys() & color["range_hashes"].keys()
    section, = shared
    require(section == "0x6d9e7c..0x6d9e90" and ranges[section] == color["range_hashes"][section],
            "shared factory range")
    edges = dict(ui["static"]["branch_checks"])
    ret = alloc["return_file_offset"]
    require(ret == 0x6D9E84 and edges[ret - 4] == alloc["entry"] and edges[ret] == 0x4377A0 and
            screen["pending_byte"] + 1 == alloc["requested_bytes"] == 232, "allocation coordinates")
    body = function(source, "emulate")
    registry, = [n.value for n in body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                 and ast.unparse(n.value.func) == "run" and any(k.arg == "r5" for k in n.value.keywords)]
    require(("read(screen)", "BASE + DETAIL_VTABLE") in assertions(body) and
            (f"read(screen + {screen['pending_byte']}, 'B')", "0") in assertions(body),
            "registry postconditions")
    require(ast.dump(registry) == ast.dump(ast.parse(
        "run(0x6D8F3C, end=0x6DA178, r4=registry, r5=DETAIL_ID)", mode="eval").body),
        "registry fixture passes the ID directly")
    return {
        "shared_range": section, "recorded_sha256": ranges[section],
        "allocation_return_site": hex(ret), "static_constructor_target": hex(edges[ret]),
        "separate_registry_entry": hex(ast.literal_eval(registry.args[0])),
        "slot_offset": hex(route["registry_slot"]), "pending_byte_offset": hex(screen["pending_byte"]),
        "single_run_through_allocator_and_constructor": False,
    }


def analyze():
    paths = [ROOT / name for name in ("analysis/ui-dispatch.json", "analysis/color-ui.json",
                                      "verify_ui_dispatch.py", "verify_color_ui.py")]
    contents = [p.read_bytes() for p in paths]
    ui, color = map(json.loads, contents[:2])
    require(ui["decoded_sha256"] == color["decoded_sha256"] == IMAGE, "recorded image identity")
    d = ui["replay"]["dispatch"]
    edits = check_harness(contents[2], d)
    visits = transitions(d)
    copies, a, b = copy_controls(d, visits["parent_record_after_empty_slot"], edits)
    return {
        "scope": "Public PC replay records and harness structure only. No new firmware execution, "
                 "RTOS delivery, display or hardware check.",
        "decoded_sha256_from_records": IMAGE,
        "public_sha256": {p.name: sha256(c).hexdigest() for p, c in zip(paths, contents, strict=True)},
        "direct_occupied_grid_null_means_untested": occupied(d["direct_occupied_queue_cases"]),
        "parent_and_separate_transition_controls": visits,
        "separate_copy_trials": copies,
        "conditional_two_source_model": design(a, b),
        "comparison_to_separate_color_trial": color_comparison(ui, color, contents[3]),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = analyze()
    if args.compare:
        require(report == json.loads(args.compare.read_bytes()), "snapshot differs")
    print(json.dumps(report, indent=2))
