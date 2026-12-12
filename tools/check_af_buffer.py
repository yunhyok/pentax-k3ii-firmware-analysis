"""Compare AF fixture pointer layouts and bound reuse of outbound bytes.

Only the published Python fixtures and JSON are read. No firmware is executed.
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
SOURCE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
BASE = 0x02000000


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fixture(source):
    """Parse emulator setup without importing either verifier."""
    functions = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
                 and n.name == "emulate"]
    function, = functions
    return function


def layout(function):
    loop, = [n for n in function.body if isinstance(n, ast.For)
             and ast.unparse(n.target) == "(obj, fields)"]
    fields = {}
    for obj, mapping in (pair.elts for pair in loop.iter.elts):
        if isinstance(obj, ast.Name):
            for offset, pointer in zip(mapping.keys, mapping.values):
                key = f"{obj.id}+{offset.value:#x}"
                require(key not in fields, "duplicate pointer initializer")
                fields[key] = pointer.id
    return fields


def check_calls(drive, control):
    """Check call shapes omitted from the JSON. The source hashes pin the enclosing code."""
    def calls(function):
        return Counter(ast.dump(node) for node in ast.walk(function) if isinstance(node, ast.Call))

    def matches(source_calls, pattern):
        return source_calls[ast.dump(ast.parse(pattern, mode="eval").body)] == 1

    drive_calls, control_calls = calls(drive), calls(control)
    for source_calls, label in ((drive_calls, "capability destination"),
                                (drive_calls, "lens transaction payload source"),
                                (control_calls, "lens response destination")):
        require(matches(source_calls, f'require(reg("r3"), sdm + 4, "{label}")'), label)
    require(matches(drive_calls, "write(position + 0x9e, 0x345, 2)")
            and matches(drive_calls, "run(0x52e38, 0x4e0f8, r0=motor, r1=5)")
            and matches(control_calls, 'vm.mem_write(sdm + 4, prior_reply.to_bytes(2, "big"))'),
            "drive seed, stop or control seed")
    return {"transfer_pointer": "sdm+4", "drive_seed": "position+0x9e = 0x0345",
            "drive_prepare_arg": 5, "drive_stop_offset": "0x4e0f8"}


def compare_layouts(drive, control):
    links = [k for k, target in drive.items() if target == "position"]
    require(links == ["motor+0x14", "motor+0x18", "comm+0x1c", "comm+0x20", "comm+0x24"]
            and [control.get(k) for k in links] == ["position", "pulse", None, "position", "pulse"]
            and drive["motor+0x10"] == control["motor+0x10"] == "comm"
            and drive["comm+0x30"] == control["comm+0x30"] == "sdm", "fixture pointer layout")
    return {k: control.get(k) for k in links}


def predictions(markers):
    """High and low byte could each come from any candidate's +0x9e halfword."""
    return {(a, b): (markers[a] & 0xFF00) | (markers[b] & 0xFF)
            for a, b in product(markers, repeat=2)}


def marker_contrast(links, staged):
    fixed = predictions(dict.fromkeys(links, staged))
    markers = dict(zip(links, (0x0111, 0x0222, 0x0333, 0x0444, 0x0555)))
    split = predictions(markers)
    require(set(fixed.values()) == {staged} and len(set(split.values())) == len(split)
            and staged not in split.values(), "marker separation")
    return {
        "assumption": "Synthetic direct byte copies from +0x9e, high and low sources "
                      "chosen independently. No claim that firmware reads these paths.",
        "ordered_pairs": len(fixed),
        "distinct_words_shared_object": len(set(fixed.values())),
        "hypothetical_split_markers": {k: f"{v:#06x}" for k, v in markers.items()},
        "distinct_words_split_objects": len(set(split.values())),
        "constant_0x0345_matches_split": staged in split.values(),
    }


def check_records(drive, control):
    for doc in (drive, control):
        require(doc["decoded_sha256"] == SOURCE and doc["firmware_version"] == "1.12"
                and doc["image_base"] == BASE, "source identity")
    motor = control["control"]
    query = motor["lens_calculation_query"]
    require(motor["motor_prepare"] == drive["drive"]["prepare"] == 0x52E38
            and motor["motor_prepare_arg"] == 8 and motor["target_pulse_offset"] == 0x9E
            and motor["target_position_offset"] == 0x166
            and query["command"] == 0x8211 and query["reply_bytes"] == 2
            and query["response_word_order"] == "big-endian", "request parameters")
    for doc, edges in (
        (drive, {0x4E0F4: 0x94204, 0x94A9C: 0x93D24}),
        (control, {0x94E14: 0x94204, 0x94DF8: 0x94204, 0x4E694: 0x94204,
                   0x94478: 0x93F94, 0x94858: 0x93F94}),
    ):
        found = {r["file_offset"]: r["target_va"] - BASE for r in doc["branch_checks"]}
        require(all(found.get(k) == v for k, v in edges.items()), "dispatcher or transfer")
    require({0x93D24, 0x93F94} <= set(drive["numeric"]["stubbed_file_offsets"])
            and control["numeric"]["stubbed_file_offsets"] == [0x93F94], "transfer hooks")
    prefix = control["ranges"]["lens_acquisition_prefix"]
    acq = control["numeric"]["acquisition_cases"]
    odd, = [r for r in acq if r["case"] == "fresh_bit_zero_set"]
    require(prefix["start"] == 0x94DC4 and prefix["end_exclusive"] == 0x94E18
            and odd["reply"] == 0x41 and odd["transport_status"] == 0
            and odd["end_va"] == BASE + 0x94E0C and odd["transactions"] == [[0x8205, 1]]
            and len(acq) == 8
            and all(r["transactions"] in ([], [[0x8205, 1]]) for r in acq),
            "initialization stops")
    runs = drive["numeric"]["drive_cases"]
    sent = [r for r in runs if r["route"] == "lens_transaction"]
    require(len(runs) == 6 and len(sent) == 3
            and all(r["lens_transactions"] == [[0x8920, 1], [0x8900, 2]]
                    and r["outbound_payloads"] == [[0], [3, 69]] for r in sent)
            and all(r["route"] == "body_driver" and not r["lens_transactions"]
                    and not r["outbound_payloads"] for r in runs if r not in sent), "outbound observations")
    lens = control["numeric"]["lens_control_cases"]
    require(len(lens) == 3 and {r["computed_request"] for r in lens} == {258, 0, 513}
            and all(r["transactions"] == [[0x8211, 2]]
                    and r["prepare_argument"] == (8 if r["computed_request"] else None)
                    and r["continuation_va"] == (BASE + 0x52E98 if r["computed_request"]
                                                 else 0x2350) for r in lens), "control stops")
    return {
        "drive_lens_cases": len(sent),
        "drive_outbound_bytes": sent[0]["outbound_payloads"],
        "control_lens_cases": len(lens),
        "control_positive_prepare_arg": motor["motor_prepare_arg"],
        "control_positive_stop_offset": "0x52e98",
        "control_zero_stop_va": "0x2350",
        "control_requests": [r["computed_request"] for r in lens],
        "initialization_cases": len(acq),
        "initialization_0x41_success_stop_offset": hex(odd["end_va"] - BASE),
        "static_dispatch_site": "0x94e14",
        "static_dispatch_command": None,
    }


def request(word):
    return word if word < 0x8000 else 0


def reuse(staged, first, observed):
    """Count positions with different values, not writes or intervening calls."""
    minimum = {}
    high, low = set(), set()
    for word in range(65536):
        q = request(word)
        changed = staged ^ word
        if not changed & 0xFF:
            high.add(q)
        if not changed & 0xFF00:
            low.add(q)
        distance = int(bool(changed & 0xFF00)) + int(bool(changed & 0xFF))
        minimum[q] = min(minimum.get(q, 2), distance)
    require(high & low == {request(staged)}
            and high | low == {q for q in minimum if minimum[q] < 2}, "editable bytes")
    one_byte = {request(first * 256 + lo) for lo in range(256)}
    counts = Counter(minimum.values())
    return {
        "assumption": "Same buffer at a hypothetical later 0x8211 with no reply update, "
                      "enabled signed big-endian calculation. No inter-probe order inferred.",
        "0x8920_observed_byte_only": {"unknown_low_byte": True,
                                     "request_range": [min(one_byte), max(one_byte)]},
        "0x8900_unchanged_request": request(staged),
        "0x8900_distinct_requests_allowing_changes": {
            "high_byte_only": len(high), "low_byte_only": len(low),
            "at_most_one_byte": len(high | low), "unrestricted": len(minimum),
        },
        "0x8900_requests_by_minimum_changed_positions": {str(i): counts[i] for i in range(3)},
        "0x8900_minimum_for_control_requests": {str(q): minimum[q] for q in observed},
    }


def analyze():
    def read(name):
        return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))

    # The earlier public report pins the templates including r3 assertions,
    # the drive seed and the stopping points omitted from the drive JSON.
    sources = {name: (ROOT / name).read_bytes()
               for name in ("verify_af_drive.py", "verify_af_control.py")}
    hashes = {name: sha256(raw).hexdigest() for name, raw in sources.items()}
    require(hashes == read("af-response.json")["public_verifier_sha256"], "fixture revisions")
    drive, control = (fixture(raw) for raw in sources.values())
    calls = check_calls(drive, control)
    links = compare_layouts(layout(drive), layout(control))
    checked = check_records(read("af-drive.json"), read("af-control.json"))
    first, second = checked["drive_outbound_bytes"]
    staged = int.from_bytes(second, "big")
    return {
        "scope": "Public records and conditional calculations only. No firmware or camera run.",
        "decoded_sha256_from_records": SOURCE,
        "public_verifier_sha256": hashes,
        "fixture_calls": calls,
        "observed": checked,
        "control_targets_for_drive_position_links": links,
        "source_model": marker_contrast(links, staged),
        "reuse_model": reuse(staged, first[0], checked["control_requests"]),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = analyze()
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
