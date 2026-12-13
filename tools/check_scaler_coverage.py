"""Compare public K-3 II scaler probes, inputs and stop points without loading firmware.

SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import ast
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
NAMES = ("scaler-gate", "masked-scaler", "cpp-handoff")
LAYOUTS = (("fresh_mode1", None, 0), ("mode0_then_mode1_same_base", 0x11000013, 0),
           ("mode0_then_mode1_shifted_base", 0x11010013, 1))


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def harness(code):
    """Inspect syntax, never execute a probe or import its dependencies."""
    tree = ast.parse(code)
    for call in ast.walk(tree):
        if isinstance(call, ast.Call) and ast.unparse(call.func) == "require":
            call.args.pop()  # assertion description
    function, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "emulate"]
    return function


def ordered(block, expected):
    rest = iter(map(ast.dump, block))
    for node in ast.parse(expected).body:
        check(ast.dump(node) in rest, f"missing or reordered: {ast.unparse(node)}")


def loop_in(function, names):
    loop, = [s for s in function.body if isinstance(s, ast.For) and ast.unparse(s.target) == names]
    return loop


def audit(gate, masked, cpp):
    """Distinguish a probe inside a loop from a single probe after its last iteration."""
    full, pair, handoff = map(harness, (gate, masked, cpp))
    grid = loop_in(full, "(outputs, flags, state5e, packet_variant)")
    check(ast.unparse(grid.iter) == "itertools.product(range(4), range(4), range(2), range(2))",
          "grid axes")
    ordered(grid.body, """
for offset, value in ((0x3E, outputs & 1), (0x3F, outputs >> 1),
                      (0x45, outputs & 1), (0x46, outputs >> 1),
                      (0x40, flags & 1), (0x42, flags >> 1), (0x5E, state5e)):
    write(job + offset, value, fmt="B")
write(payload + 0x38, 0xA5, fmt="B")
run(0x6DC2D0, r0=controller, r1=job, r2=packet_variant)
require(vm.mem_read(payload + 0x38, 1)[0], 0)
write(sp + 0x2C, payload)
run(0x5804A0, 0x5808A8)
require(reg("r0"), 0)
""")
    layout = loop_in(pair, "(label, old_base, reservation)")
    check(ast.literal_eval(layout.iter) == LAYOUTS, "layout inputs")
    ordered(pair.body, """
ordinary_offsets = (0x2140, 0x21E8, 0x2204)
auxiliary_offsets = (0x2354, 0x238C, 0x23A8)
""")
    boundary, = [n for n in pair.body if isinstance(n, ast.FunctionDef) and n.name == "boundary"]
    ordered(boundary.body, """
if address == BASE + 0x57F904:
    scale_calls.append([reg("r1") - job, reg("r2") - job])
elif address == BASE + 0x576AC4:
    src = reg("r1")
    encode_calls.append({"descriptor": src - job, "planes": planes(src)})
    set_reg("r0", 0)
else:
    notices.append(reg("r1"))
set_reg("pc", reg("lr"))
""")
    ordered(layout.body, """
if old_base is not None:
    write(job + 0xD8, old_base)
    run(0x6609AC, r0=job)
write(job + 0xD8, 0x11000013)
run(0x6609AC, r0=job)
write(job + 0x42, reservation, fmt="B")
run(0x659EC8, 0x659FB0, r4=job, r8=job+0x2354, sb=reservation)
require(uc.mem_read(scaler + 0x38, 1)[0], 0)
scale_calls.clear()
notices.clear()
write(sp + 0x2C, scaler)
run(0x580040, 0x580094)
run(0x5804A0, 0x5808A8, r5=device)
require(scale_calls, [])
write(scaler + 0x38, 1, fmt="B")
run(0x5804A0, 0x5808A8, r5=device)
require(scale_calls, [[0x2354, 0x238C], [0x238C, 0x23A8]])
require(notices, [0x020C0001])
run(0x6DBA14, 0x6DBEE0, r6=notices[0])
run(0x6DBA14, 0x6DBC20, r6=0x020C0002)
require(reg("r1"), 2)
run(0x65DC34, r0=job, r1=2)
write(job + 0x65, reservation, fmt="B")
run(0x6593B0, r0=job, r1=16)
encode_calls.clear()
notices.clear()
run(0x576FB8, 0x577048, r5=device, r7=message)
require(encode_calls, expected)
require(notices, [0x03000004])
""")
    check(sum(isinstance(n, ast.Name) and n.id == "notices" for n in ast.walk(layout)) == 5,
          "notification observations")
    main = loop_in(handoff, "(mask, second, blend_mode)")
    ordered(handoff.body[handoff.body.index(main) + 1:], """
scales.clear()
run(0x659EC8, 0x659FB0, r4=job, r8=masked, sb=0)
write(sp + 0x1C, masked)
write(sp + 0x18, job + 0x238C)
run(0x5804A0, 0x5808A8, r5=device)
require(scales, [])
write(scaler + 0x38, 1, fmt="B")
run(0x5804A0, 0x5804D8, r5=device)
require(scales, [[masked, job + 0x238C]])
""")
    for function, expected in ((full, 1), (pair, 2), (handoff, 2)):
        starts = [n for n in ast.walk(function) if isinstance(n, ast.Call)
                  and ast.unparse(n.func) == "run" and n.args
                  and isinstance(n.args[0], ast.Constant) and n.args[0].value == 0x5804A0]
        check(len(starts) == expected, "consumer invocations in source")
    return list(ast.literal_eval(main.iter))


def grid_coverage(replay):
    rows = replay["cases"]
    axes = [(r["output_flags"], r["flags40_42"], r["initial_state5e"], r["packet_variant"])
            for r in rows]
    check(len(rows) == replay["case_count"] and
          sorted(axes) == list(product(range(4), range(4), range(2), range(2))), "grid")
    measured = set()
    for row, (out, flags, state, packet) in zip(rows, axes):
        sub = row["submission"]
        check(sub["request_offset"] == (0x1C if packet else 8)
              and sub["fields"][1] - sub["fields"][3] == 0xA7B4, "request")
        check(row["gate_writes"] == [dict(pc=0x71B090, offset=0x38, width=1, value=0)]
              and row["consumer_gate"] == 0, "setup and consumer")
        low, high = out & 1, out >> 1
        measured.add((low, high, low, high, flags & 1, flags >> 1, state, packet))
    domain = set(product((0, 1), repeat=8))
    absent = domain - measured
    groups = Counter((a != c, b != d) for a, b, c, d, *_ in absent)
    check((False, False) not in groups, "missing coupled input")
    return {"axes": ["+3e", "+3f", "+45", "+46", "+40", "+42", "+5e", "packet_variant"],
            "recorded": len(measured), "independent_binary_model": len(domain),
            "absent": len(absent), "absent_by_mismatch": {
                "3e_45_only": groups[True, False], "3f_46_only": groups[False, True],
                "both": groups[True, True]}}


def boundaries(gate, masked, cpp):
    a, b, c = [r["static"] for r in (gate, masked, cpp)]
    setup = a["ranges"]["complete_module2_setup"]
    check(setup == b["ranges"]["scaler_parameter_setup"]
          and (setup["start"], setup["end_exclusive"]) == (0x659E78, 0x65A480), "setup range")
    edges = [a["edges"], b["edges"]["scaler_producers_and_gate"], c["edges"]["scaler_and_jpeg"]]
    check(all([0x5804A4, 0x71C440] in e and [0x5804AC, 0x5808A8] in e for e in edges),
          "shared consumer branch")
    check(all([0x5804D4, 0x57F904] in e for e in edges[1:])
          and [0x580878, 0x57F904] in edges[1], "scaler calls")
    spans = [a["ranges"]["gate_consumer"], c["ranges"]["scaler_alternate_gate"],
             b["ranges"]["auxiliary_scaler_worker"]]
    check(all(s["start"] == 0x5804A0 for s in spans) and
          [s["end_exclusive"] for s in spans] == [0x5804B0, 0x5804D8, 0x5808A8], "consumer ranges")
    refs = {int(k): v for k, v in b["literal_reads"].items()}
    check(refs == {0x580898: 0x020C0001, 0x580A44: 0x020C0002}, "event references")
    return {"setup_sha256_as_reported": setup["sha256"],
            "source_start": hex(spans[-1]["start"]),
            "injected_stop_exclusive": {"cpp_handoff": hex(spans[1]["end_exclusive"]),
                                        "masked_scaler": hex(spans[2]["end_exclusive"])},
            "notification_references": [
                {"event": f"0x{event:08x}", "reference": hex(pc),
                 "in_masked_worker_interval": spans[2]["start"] <= pc < spans[2]["end_exclusive"]}
                for pc, event in sorted(refs.items())]}


def layout_coverage(masked, cpp, inputs):
    rows = masked["layout_cases"]
    cases = cpp["handoff_cases"]
    check(inputs == [(c["mask_byte"], c["second_cpp_pass"], c["injected_blend_mode"])
                     for c in cases] and len(cases) == 4, "CPP inputs")
    check(len(rows) == len(LAYOUTS), "layout count")
    first = cpp["injected_alternate_scaler_gate_launch_job_offsets"]
    check(first == [0x2354, 0x238C], "CPP first launch")
    totals, matches = Counter(), []
    for row, (label, base, choice) in zip(rows, LAYOUTS):
        check((row["layout_history"], row["reservation_flag"]) == (label, choice), "layout key")
        pairs = row["injected_gate_scaler_pairs"]
        check(not row["initialized_gate_launches"] and pairs == [first, [first[1], 0x23A8]],
              "masked launches")
        ordinary, aux = row["ordinary_plane_triplets"], row["auxiliary_plane_triplets"]
        check(len(ordinary) == len(aux) == 3 and all(len(p) == 3 for p in ordinary + aux)
              and all(all(p) for p in aux), "plane triples")
        check([a == b for a, b in zip(ordinary, aux)] == row["same_plane_addresses_by_pair"],
              "plane equality")
        encodes = row["jpeg_ancillary_inputs"]
        check([e["descriptor"] for e in encodes] == [0x21E8, 0x2204][:2-choice], "JPEG order")
        comparison = []
        for i, enc in enumerate(encodes, 1):
            planes = enc["planes"]
            check(planes == ordinary[i], "JPEG source")
            if base is None:
                check(planes == [0, 0, 0], "fresh planes")
                outcome = "all_zero"
            else:
                delta = {x - y for x, y in zip(planes, aux[i])}
                check(delta == {base - 0x11000013}, "plane deltas")
                outcome = "equal" if delta == {0} else "plus_0x10000"
            totals[outcome] += 1
            comparison.append([hex(pairs[i-1][1]), hex(enc["descriptor"]), outcome])
        matches.append({"layout": label, "seed_42_sb_then_65": choice,
                        "stage_destination_jpeg_descriptor_relation": comparison})
    return {"cpp_loop_rows": len(cases), "cpp_injected_after_loop": 1,
            "masked_stage_calls_after_injection": sum(len(r["injected_gate_scaler_pairs"]) for r in rows),
            "layouts": matches, "jpeg_input_triplets_after_injection_and_seeded_completion": dict(totals),
            "jpeg_only_after_initialized_control": 0,
            "notifications": "One progress assertion per layout spans both consumer runs. "
                             "Completion is supplied directly to the dispatcher."}


def analyze():
    paths = [ROOT / "analysis" / f"{name}.json" for name in NAMES]
    paths += [ROOT / ("verify_" + name.replace("-", "_") + ".py") for name in NAMES]
    data = [p.read_bytes() for p in paths]
    inputs = audit(*data[3:])
    records = [json.loads(raw) for raw in data[:3]]
    check(all(r["decoded_sha256"] == IMAGE for r in records), "image ID")
    gate, masked, cpp = records
    return {"decoded_sha256_as_reported": IMAGE,
            "input_sha256": {p.relative_to(ROOT).as_posix(): sha256(b).hexdigest()
                             for p, b in zip(paths, data)},
            "intervals": boundaries(*records), "controller_inputs": grid_coverage(gate["original_a32"]),
            "injected_trials": layout_coverage(masked["synthetic_a32"], cpp["synthetic_a32"], inputs),
            "scope": "Published records, selected probe syntax and a binary input model. "
                     "No new firmware execution, timestamped callback trace or camera observation."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = analyze()
    if args.compare:
        check(report == json.loads(args.compare.read_bytes()), "snapshot")
    print(json.dumps(report, indent=2))
