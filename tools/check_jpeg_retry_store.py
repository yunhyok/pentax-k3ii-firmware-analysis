"""Check which published K-3 II JPEG counts can be followed into StoreImage.

Reads only JSON and Python syntax. No original firmware or emulator is needed.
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
NAMES = ("alternate-buffers", "store-image-records", "jpeg-buffers")
FILES = tuple(f"analysis/{n}.json" for n in NAMES) + tuple(
    "verify_" + n.replace("-", "_") + ".py" for n in NAMES)
SLOTS = [0x23C4, 0x23DC]


def check(condition, label):
    if not condition:
        raise ValueError(label)


def function(tree, name):
    fn, = [s for s in tree.body if isinstance(s, ast.FunctionDef) and s.name == name]
    return fn


def loop(fn, target):
    node, = [s for s in fn.body if isinstance(s, ast.For) and ast.unparse(s.target) == target]
    return node


def ordered(node, source):
    """Look for statements in the same block, in order. Ignore assertion messages."""
    rest = iter(map(ast.dump, node.body))
    for step in ast.parse(source).body:
        check(ast.dump(step) in rest, "probe step: " + ast.unparse(step))


def entries(node):
    calls = sorted((c for c in ast.walk(node) if isinstance(c, ast.Call)
                    and ast.unparse(c.func) == "run"), key=lambda c: c.lineno)
    return [ast.literal_eval(c.args[0]) for c in calls]


def audit(alt, store, jpeg):
    """Check fixture boundaries, object setup, count checks and source of commands."""
    trees = [ast.parse(s) for s in (alt, store, jpeg)]
    for tree in trees:
        for call in ast.walk(tree):
            if isinstance(call, ast.Call) and ast.unparse(call.func) == "require":
                call.args.pop()
    a, s, j = [function(tree, name) for tree, name in
               zip(trees, ("emulate", "emulate_jpeg_completion", "emulate"))]

    ordered(a, """
job, device, sp, ret = 0x10000000, 0x10020000, 0x10038000, 0x1003E000
jpeg_input, jpeg_output = job + 0x2500, job + 0x2600
planes, destination, capacity = [0x12100100, 0x12200200, 0x12300300], 0x12400400, 800
write(jpeg_output, destination, 0, capacity, 0)
""")
    first = loop(a, "(count, retries)")
    retry = loop(a, "(selector, quality, reported, expected_qualities)")
    ordered(first, """
write(device + 0x28, count)
run(0x576C60, 0x576C80 if retries else 0x576CA0, r4=device, sb=jpeg_output)
""")
    hook = function(a, "hardware_boundary")
    ordered(hook, """
if address == BASE + 0x53D700:
    descriptor = emulator.reg_read(arm.UC_ARM_REG_R2)
    require(read(descriptor, 4), planes + [destination])
    require(read(descriptor + 0x18), [capacity])
    count = next(counts)
    calls.append({"quality": read(descriptor + 0x20)[0], "reported_count": count})
    write(device + 0x28, count)
emulator.reg_write(arm.UC_ARM_REG_PC, emulator.reg_read(arm.UC_ARM_REG_LR))
""")
    ordered(retry, """
counts = iter(reported)
write(sp, selector, 0)
result = run(0x576780, r0=device, r1=jpeg_input, r2=jpeg_output, r3=quality)
require(result, expected_qualities[-1])
require(read(jpeg_output + 0xC), [reported[-1]])
""")
    check(first.end_lineno < hook.lineno < retry.lineno and a.body[-2] is retry
          and isinstance(a.body[-1], ast.Return) and entries(a)[-2:] == [0x576C60, 0x576780]
          and entries(retry) == [0x576780], "independent retry call and return")

    ordered(s, """
capture, stack, stop = 0x10040000, 0x100F0000, 0x100F1000
out_desc = (capture + 0x23C4, capture + 0x23DC)
""")
    ordered(function(s, "store_descriptor"), """
run(0x576C4C, end=0x576C58, r4=receiver, sb=out)
require(get(out + 0xC), count)
return get(out + 0xC)
""")
    boundary = loop(s, "(count, limit, accepted)")
    connected = loop(s, "(split, counts)")
    ordered(boundary, """
put(out_desc[0] + 8, limit)
codec_completion(count)
observed = store_descriptor(count, out_desc[0])
end = 0x576CA0 if accepted else 0x576C80
run(0x576C60, end=end, r4=receiver, sb=out_desc[0])
""")
    check(boundary.end_lineno < connected.lineno and entries(boundary) == [0x576C60]
          and 0x576780 not in entries(s), "boundary probe before connected cases")
    ordered(connected, """
vm.mem_write(capture, bytes(0x16470))
for off, cap in ((0x2E4, 0x2000), (0x2E8, 0x1000)):
    put(capture + off, cap)
run(0x660844, end=0x6608B0, r4=capture)
run(0x6593B0, capture, 16)
require([get(capture + 0xA81C + off) for off in (0x14, 0x18)], list(out_desc))
require([get(addr + 0xC) for addr in out_desc], [0, 0])
completions = []
completed_lengths = list(counts) if split else [counts[0], counts[0]]
require([get(addr + 0xC) for addr in out_desc], list(counts) if split else [counts[0], 0])
run(0x6DBA14, end=0x6DBDBC, r4=capture, r6=0x03000002)
run(0x6DC2D0, controller, capture, 0, end=0x6FEA38)
run(0x5A97D0, end=0x5A8848, r5=store)
""")
    codecs = loop(connected, "(index, counter)")
    requests = loop(connected, "(index, record)")
    check(entries(connected) == [0x653BAC, 0x653D74, 0x6554F4, 0x660808, 0x660844, 0x6593B0,
                                 0x576AF8, 0x53D880, 0x576C60, 0x6DBA14, 0x6DC2D0, 0x5A97D0,
                                 0x5A88AC, 0x82D8B8, 0x81C110, 0x834340], "connected probe order")
    check(ast.unparse(codecs.iter) == "enumerate(counts)"
          and ast.unparse(requests.iter) == "enumerate(records)", "indexed calls")
    ordered(codecs, """
codec_completion(counter)
observed = store_descriptor(counter, out_desc[index])
run(0x576C60, end=0x576CA0, r4=receiver, sb=out_desc[index])
""")
    ordered(requests, """
run(0x5A88AC, end=0x5A8340, r4=store, r5=index)
destination = run(0x81C110, slots[2])
size = run(0x834340, slots[2])
""")
    ordered(j, """
ram, job, device, request = 0x10000000, 0x10000000, 0x10020000, 0x10024000
write(job + 0x2E4, 0x1003)
lengths = (0x123456, 0x789AB)
write(job + 0x190, *bases)
run(0x660844, 0x6608B0, r4=job)
run(0x6DBA14, 0x6DBDB4, r6=0x03000002)
run(0x65DC34, r0=job, r1=module)
""")
    streams = loop(j, "(stream, (base, length))")
    ordered(streams, """
out = job + 0x23C4 + 0x18 * stream
write(0x200E0020, length)
run(0x576008, 0x576030, r0=device, r1=0x02060001, r2=length)
run(0x576C4C, 0x576C58, r4=device, sb=out)
require(read(out + 0xC), length)
""")
    calls = entries(j)
    check(calls[-9:] == [0x576C4C, 0x6DBA14, 0x65DC34, 0x657938, 0x657984,
                         0x5A8274, 0x82D8B8, 0x81C110, 0x834340]
          and not set(calls) & {0x576C60, 0x576780}, "separate direct completion slices")
    return ast.literal_eval(boundary.iter), ast.literal_eval(connected.iter)


def compare(alt, store, jpeg, inputs):
    bridge = store["jpeg_completion_bridge"]
    check(all(d["decoded_sha256"] == IMAGE for d in (alt, store, jpeg, bridge))
          and store["firmware_version"] == "1.12"
          and alt["candidate_load_base"] == bridge["code_va_base"] == jpeg["base"] == 0x02000000,
          "image identity")
    ae, je = (d["static"]["edges"] for d in (alt, jpeg))
    check([0x576C98, 0x576780] in ae["jpeg_retry"]
          and [0x576C98, 0x576780] in je["jpeg_input_output"]
          and [0x6608A0, 0x78557C] in ae["jpeg_destinations"]
          and [0x6608A0, 0x78557C] in je["jpeg_input_output"]
          and [0x57676C, 0x78557C] in ae["jpeg_retry"]
          and all([pc, 0x78557C] in je["jpeg_length_to_store"] for pc in (0x576C54, 0x57676C)),
          "shared setter and retry call")
    layout, bounds = jpeg["buffer_layout"], bridge["boundaries"]
    check(layout["jpeg_output_descriptors"] == SLOTS and layout["store_request_main_index"] == 2
          and bounds["descriptor_length"] == [0x576C4C, 0x576C58]
          and bounds["count_guard_entry"] == 0x576C60
          and bounds["controller_completion"] == [0x6DBA14, 0x6DBDBC]
          and bounds["store_request"] == [0x5A88AC, 0x5A8340], "entry points")

    probe = alt["synthetic_a32"]
    cap, dest = probe["retry_capacity"], probe["retry_shared_destination"]
    check((cap, dest) == (800, 0x12400400) and probe["hooked_retry_boundaries"]
          == [0x53D700, 0x70C408, 0x70C3E8, 0x53DC10], "retry fixture")
    initial = probe["jpeg_initial_gates"]
    check([r["count"] for r in initial] == [0, 1, cap, cap + 1]
          and all(r["capacity"] == cap and r["calls_retry_path"] == (not 0 < r["count"] <= cap)
                  for r in initial), "first gate")
    last = []
    for r in probe["jpeg_retry_cases"]:
        final = r["attempts"][-1]
        check(r["final_descriptor_count"] == final["reported_count"]
              and r["returned_quality"] == final["quality"], "final count versus return value")
        last.append((r["selector"], r["final_descriptor_count"], r["returned_quality"]))
    check(last == [(0, 260, 300), (1, 801, 100), (2, 800, 100), (9, 1, 800)],
          "retry controls")

    guards, connected = inputs
    controls = bridge["count_boundary_cases"]
    check(guards == ((0, 4096, False), (4096, 4096, True), (4097, 4096, False))
          and [(r["injected_count"], r["limit"], r["accepted"]) for r in controls] == list(guards)
          and all(r["descriptor_count"] == r["injected_count"]
                  and r["end_exclusive"] == (0x576CA0 if r["accepted"] else 0x576C80)
                  for r in controls), "isolated boundary cases")
    rows = bridge["connected_cases"]
    check(connected == ((True, (4660, 4096)), (False, (5497,)))
          and [(r["split_destinations"], tuple(r["injected_codec_counts"])) for r in rows]
          == list(connected), "connected inputs")
    caps = (8192, 4096)
    outputs = []
    for case in rows:
        split, counts = case["split_destinations"], case["injected_codec_counts"]
        codecs = case["codec_completions"]
        check(case["store_event"] == 0x00800001 and len(counts) == len(codecs) == (2 if split else 1)
              and len(case["requests"]) == 2, "connected cardinality")
        writes = [[0x65E178, 0x2EC, 4, counts[0]], [0x65E178, 0x2F0, 4, counts[-1] if split else 0]]
        if not split:
            writes.append([0x65E1A0, 0x2F0, 4, counts[0]])
        check(case["native_length_writes"] == writes
              and case["capture_lengths"] == [counts[0], counts[-1]], "capture stores")
        for i, row in enumerate(codecs):
            length = counts[i]
            check(row["stream"] == i and 0 < length <= caps[i]
                  and length == row["synthetic_count"] == row["descriptor_count"]
                  and row["completion_mmio_reads"][0][1:] == [0x200E0020, 4, length]
                  and [c[2:] for c in row["native_callback_args"]] == [[0x02060001, length]] * 3,
                  "codec count and callbacks")
            dest_i = row["programmed_mmio_addresses"][-1]
            check(dest_i == 0x11000010 + 0x2000 * i, "codec destination")
            indices = [i] if split else [0, 1]
            for index in indices:
                req = case["requests"][index]
                check(req["index"] == index and req["record_offset"] == 0xA860 + 0x3FC * index
                      and req["descriptor_offset"] == req["record_offset"] + 4
                      and req["length"] == length and req["address"] == dest_i, "indexed request")
            outputs.append({"split": split, "output_offset": hex(SLOTS[i]), "count": length,
                            "capacity_input": caps[i], "request_indices": indices})
    streams = jpeg["replay"]["synthetic_streams"]
    check([(r["stream"], r["completed_size"]) for r in streams] == [(0, 0x123456), (1, 0x789AB)]
          and all(r["store_size"] == r["completed_size"] and r["store_source"] == r["destination"]
                  for r in streams)
          and jpeg["replay"]["completion_message"] == {"command": 0x03000002, "module": 16},
          "direct completion slices")
    gate_counts = {r["count"] for r in initial}
    guard_pairs = {(r["descriptor_count"], r["limit"]) for r in controls}
    return {
        "static_setter": {"target": "0x78557c", "initializer": "0x6608a0",
                          "initial": "0x576c54", "retry": "0x57676c"},
        "alternate": {
            "output_offset": "0x2600", "destination": hex(dest), "capacity": cap,
            "last_selector_count_return": last,
            "counts_in_both_initial_and_retry_probes": sorted(gate_counts & {n for _, n, _ in last}),
            "stop": "Direct retry call returns to the harness. No controller or request follows.",
        },
        "store_image": {
            "boundary_output_offset": hex(SLOTS[0]),
            "connected_after_capture_reset": outputs,
            "count_limit_matches_across_reset": [
                [r["count"], r["capacity_input"], r["output_offset"]] for r in outputs
                if (r["count"], r["capacity_input"]) in guard_pairs],
            "controller_command": "0x03000002 supplied by probe after initial acceptance",
        },
        "separate_jpeg": {
            "output_offsets": list(map(hex, SLOTS)), "store_lengths": [r["store_size"] for r in streams],
            "stop": "Descriptor write stops before the guard. Probe starts controller separately.",
        },
        "same_output_after_retry_to_request": "unverified",
    }


def design(capacity):
    """Model six response patterns with a shared positive control."""
    check(1 < capacity < 2**32 - 2, "model capacity")
    outcomes = list(product((None, capacity), (None, capacity, capacity + 1)))
    return {
        "scope": "Proposed split-output trials only. No execution. Null denotes no matching request.",
        "capacity": capacity, "initial_count": capacity + 2,
        "positive_control_final_and_expected_request": capacity - 1,
        "final_counts": [capacity, capacity + 1],
        "possible_request_length_pairs": outcomes,
        "distinct_predictions_per_single_trial": [len(set(column)) for column in zip(*outcomes)],
    }


def analyze():
    files = {name: (ROOT / name).read_bytes() for name in FILES}
    sources = audit(*(files[name] for name in FILES[3:]))
    report = compare(*(json.loads(files[name]) for name in FILES[:3]), sources)
    return {
        "scope": "Comparison of public synthetic probes. No new firmware execution or camera data.",
        "decoded_sha256_as_reported": IMAGE,
        "inputs_sha256": {name: sha256(data).hexdigest() for name, data in files.items()},
        "comparison": report,
        "conditional_model": design(report["alternate"]["capacity"]),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = json.dumps(analyze(), indent=2) + "\n"
    if args.compare:
        check(args.compare.read_bytes() == result.encode(), "snapshot mismatch")
    print(result, end="")
