"""Compare published K-3 II buffer histories and model JPEG length provenance.

Uses public records and Python fixture setup only. No firmware or camera run.
SPDX-License-Identifier: GPL-2.0-only
"""

import argparse
import ast
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
NAMES = ("capture-prepare", "buffer-history", "jpeg-buffers", "alternate-buffers",
         "store-image-records")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def bridge_setup(source):
    """Read inputs absent from the completion JSON without importing the emulator."""
    fn, = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
           and n.name == "emulate_jpeg_completion"]
    cap, = [ast.literal_eval(n.value)[0] for n in fn.body if isinstance(n, ast.Assign)
            and ast.unparse(n.targets[0]) == "(capture, stack, stop)"]
    loop, = [n for n in fn.body if isinstance(n, ast.For)
             and ast.unparse(n.target) == "(split, counts)"]
    capacities, = [n for n in loop.body if isinstance(n, ast.For)
                   and ast.unparse(n.target) == "(off, cap)"]
    fields = ast.literal_eval(capacities.iter)
    require(tuple(off for off, _ in fields) == (0x2E4, 0x2E8)
            and ast.unparse(capacities.body[0]) == "put(capture + off, cap)", "capacity inputs")
    calls = [n for n in ast.walk(loop) if isinstance(n, ast.Call)]
    start, = [n for n in calls if ast.unparse(n.func) == "run"
              and ast.unparse(n.args[0]) == str(0x660808)]
    base = next(ast.literal_eval(k.value) for k in start.keywords if k.arg == "r3")
    normalized = {ast.unparse(c) for c in calls}
    for expression in ("put(capture + 0x6b, int(split), 1)",
                       "vm.mem_write(capture, bytes(0x16470))",
                       "run(0x576c60, end=0x576ca0, r4=receiver, sb=out_desc[index])",
                       "run(0x5a88ac, end=0x5a8340, r4=store, r5=index)"):
        require(ast.unparse(ast.parse(expression)) in normalized, expression)
    return cap, base, [v for _, v in fields]


def check_layout(prepare, history, jpeg, store, cap):
    layout = jpeg["buffer_layout"]
    whole = prepare["replay"]["whole_prepare"]
    runs = whole["returned_cases"]
    require([r["job_kind"] for r in runs] == [0, 6, 11]
            and all(r["returned"] == cap and r["observed_image_or_0x13c_writes"] == 0
                    and r["unchanged_capture_pointer_offsets"] == [0x98, 0x13C, 0x160, 0x204]
                    for r in runs), "independent prepare returns")
    common = set(runs[0]["unchanged_capture_pointer_offsets"]) & set(layout["b2y_job_output_planes"])
    require(common == {0x160}, "common pointer offset")
    first = layout["store_payload"] + layout["store_main_record_base"]
    records = [first + n * layout["store_main_record_stride"] for n in range(6)]
    handoff = store["record_handoff"]
    require(records == whole["metadata_record_offsets"] == handoff["record_offsets"]
            and layout["store_record_descriptor_offset"] == handoff["descriptor_offsets_in_record"][0]
            and layout["store_request_main_index"] == 2, "embedded records")
    require(history["scaler_descriptors"] == [layout["scaler_source"], *history["jpeg_input_descriptors"]]
            and history["jpeg_input_descriptors"] == layout["scaler_destinations_and_jpeg_inputs"]
            and history["ordinary_slot4_planes"][0] != jpeg["replay"]["b2y_to_scaler_planes"],
            "descriptor offsets versus synthetic planes")
    return {
        "prepare_cases": len(runs),
        "common_supplied_plane_offset": hex(common.pop()),
        "same_synthetic_capture_base": hex(cap),
        "common_record_offsets": [hex(r) for r in records],
        "common_jpeg_input_offsets": [hex(i) for i in history["jpeg_input_descriptors"]],
        "same_ordinary_plane_triplet": False,
    }


def pool_matches(history, jpeg):
    """Numeric intersections across independent fixtures, never a handoff."""
    attached = history["attached_pool_reissued_pointers"]
    slot4 = history["slot4_pool_single_entry_reacquired"]
    replay = jpeg["replay"]
    streams = replay["synthetic_streams"]
    require(history["attached_pool_acquire_results"] == [1, 0, 1]
            and len(set(attached)) == len(attached) == 4 and slot4 not in attached
            and [s["stream"] for s in streams] == [0, 1], "pool or stream identity")
    deltas = []
    for row in streams:
        mmio = row["programmed_mmio"]
        require(mmio == [p & ~15 for p in (*row["planes"], row["destination"])]
                and row["store_source"] == row["destination"]
                and row["store_size"] == row["completed_size"]
                and row["store_pointer_matches_programmed_dma"] == (mmio[-1] == row["store_source"]),
                "stream programming")
        deltas.append(row["store_source"] - mmio[-1])
    stages = {
        "separate_alignment_probe": replay["aligned_destination_layout"],
        "codec_destination_register": [r["programmed_mmio"][-1] for r in streams],
        "store_source": [r["store_source"] for r in streams],
    }
    require(all(slot4 not in values for values in stages.values()), "slot 4 control")
    return {
        "attached_pool_intersections": {
            k: [hex(p) for p in values if p in attached] for k, values in stages.items()
        },
        "store_minus_register_bytes": deltas,
        "slot4_reissued_base_matches": 0,
    }


def destinations(base, first_capacity, split):
    first = (base + 15) & ~15
    return [first, (first + first_capacity + 15) & ~15 if split else first]


def check_controls(alt, bridge):
    controls = bridge["count_boundary_cases"]
    require([(r["descriptor_count"], r["limit"], r["accepted"]) for r in controls]
            == [(0, 4096, False), (4096, 4096, True), (4097, 4096, False)]
            and all(r["descriptor_count"] == r["injected_count"] for r in controls),
            "independent count boundary")
    require([(r["count"], r["capacity"], r["calls_retry_path"])
             for r in alt["jpeg_initial_gates"]]
            == [(0, 800, True), (1, 800, False), (800, 800, False), (801, 800, True)],
            "independent retry controls")
    rows = alt["jpeg_layouts"]
    flags = [[r["reserved_prefix_flag"], r["separate_flag"]] for r in rows]
    other_flags = [[r["primary_span_flag"], r["add_job_offset_flag"]] for r in rows]
    equal = [r["slot_addresses"][0] == r["slot_addresses"][1] for r in rows]
    require(flags == [[0, 0], [0, 1], [1, 0], [1, 1]] and equal == [True, False, True, True]
            and other_flags == [[0, 0], [0, 1], [0, 1], [1, 0]]
            and all(r["slot_capacities"] == [273, 301] for r in rows), "layout controls")
    return {"other_layout_flags_with_equal_addresses": [f for f, same in zip(flags, equal) if same],
            "count_boundary_cases": len(controls), "other_initial_gate_cases": len(alt["jpeg_initial_gates"])}


def trace(case, layout, records, base, capacities):
    split = case["split_destinations"]
    counters = case["injected_codec_counts"]
    codecs = case["codec_completions"]
    addresses = destinations(base, capacities[0], split)
    require(len(counters) == len(codecs) == (2 if split else 1)
            and case["store_event"] == 0x00800001, "completion cardinality")
    for i, row in enumerate(codecs):
        count = counters[i]
        require(row["stream"] == i and row["synthetic_count"] == row["descriptor_count"] == count
                and 0 < count <= capacities[i] and row["programmed_mmio_addresses"][-1] == addresses[i]
                and row["completion_mmio_reads"][0][1:] == [layout["jpeg_count_mmio"], 4, count]
                and [v[2:] for v in row["native_callback_args"]] == [[0x02060001, count]] * 3,
                "counter, destination or callback")
    offsets = layout["jpeg_completed_length_fields"]
    require(offsets == [0x2EC, 0x2F0] and layout["jpeg_destination_fields"] == [0x190, 0x194],
            "JPEG fields")
    writes = case["native_length_writes"]
    expected = [[0x65E178, off, 4, count] for off, count in zip(offsets, counters + [0])]
    if not split:
        expected.append([0x65E1A0, offsets[1], 4, counters[0]])
    require(writes == expected, "ordered completion stores")
    final = {off: value for _, off, _, value in writes}
    requests = case["requests"]
    require(len(requests) == 2 and [final[o] for o in offsets] == case["capture_lengths"],
            "final lengths")
    for i, r in enumerate(requests):
        require(r["index"] == i and r["record_offset"] == records[i]
                and r["descriptor_offset"] == records[i] + layout["store_record_descriptor_offset"]
                and r["address"] == addresses[i] and r["length"] == final[offsets[i]],
                "request descriptor")
    return {
        "injected_counts": counters,
        "second_length_stores": [n for _, off, _, n in writes if off == offsets[1]],
        "requested_addresses": [hex(a) for a in addresses],
        "request_lengths": [r["length"] for r in requests],
        "second_request_minus_capacity_inputs": [requests[1]["length"] - c for c in capacities],
    }


def length_model(base, capacities):
    """Intersect a rectangle of split length pairs with the shared diagonal."""
    c0, c1 = capacities
    require(c0 > 0 and c1 > 0, "positive capacities")
    shared = {(x, x) for x in range(1, c0 + 1)}
    both = {(x, y) for x, y in shared if y <= c1}
    other_base = base - ((c0 + 15) & ~15)
    left, right = destinations(base, c0, False), destinations(other_base, c0, True)
    require(0 < other_base and left[0] != right[0] and left[1] == right[1], "address witness")
    return {
        "assumptions": "Ordinary layout only, no address wrap, positive initial counts within "
                       "their own capacities, no retry. Split (x,y) or shared (x,x) only.",
        "split_pairs": c0 * c1,
        "shared_pairs": len(shared),
        "ambiguous_pairs": len(both),
        "split_only_pairs": c0 * c1 - len(both),
        "shared_only_pairs": len(shared - both),
        "equal_length_overlap_inclusive": [1, max(y for _, y in both)],
        "unknown_base_witness": {
            "shared_base": hex(base), "shared_destinations": [hex(p) for p in left],
            "split_base": hex(other_base), "split_destinations": [hex(p) for p in right],
            "same_second_request_and_both_lengths": len(both),
        },
    }


def analyze():
    def read(name):
        return json.loads((ROOT / "analysis" / f"{name}.json").read_text(encoding="utf-8"))

    files = (ROOT / f"verify_{name.replace('-', '_')}.py" for name in NAMES)
    sources = {path.name: path.read_bytes() for path in files}
    prep, hist, jpeg, alt, store = docs = [read(n) for n in NAMES]
    bridge = store["jpeg_completion_bridge"]
    require(all(d["decoded_sha256"] == SOURCE for d in (*docs, store["record_handoff"], bridge))
            and prep["firmware_version"] == store["firmware_version"] == "1.12"
            and prep["image_base"] == hist["candidate_load_base"] == alt["candidate_load_base"]
            == jpeg["base"] == bridge["code_va_base"] == 0x02000000, "public source identity")
    cap, base, capacities = bridge_setup(sources["verify_store_image_records.py"])
    history = hist["synthetic_a32"]
    cases = bridge["connected_cases"]
    require([c["split_destinations"] for c in cases] == [True, False], "bridge cases")
    layout = jpeg["buffer_layout"]
    return {
        "scope": "Independent public fixtures. Numeric matches do not link frames or prove pixel equality.",
        "decoded_sha256_from_records": SOURCE,
        "public_verifier_sha256": {name: sha256(blob).hexdigest() for name, blob in sources.items()},
        "layout_comparison": check_layout(prep, history, jpeg, store, cap),
        "independent_pool_and_jpeg": pool_matches(history, jpeg),
        "independent_controls": check_controls(alt["synthetic_a32"], bridge),
        "bridge_capacity_inputs": capacities,
        "bridge_cases": {key: trace(case, layout, store["record_handoff"]["record_offsets"], base, capacities)
                         for key, case in zip(("split", "shared"), cases)},
        "conditional_model": length_model(base, capacities),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
