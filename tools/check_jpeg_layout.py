"""Audit published K-3 II JPEG layout probes and design one-flag comparisons.

Standard library only. No firmware, emulation or device access.
SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import ast
from hashlib import sha256
from itertools import combinations, product
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
FILES = ("analysis/alternate-buffers.json", "analysis/store-image-records.json",
         "verify_alternate_buffers.py", "verify_store_image_records.py")
FIELDS = ("reserved_prefix_flag", "separate_flag", "primary_span_flag", "add_job_offset_flag")
BITS = ("+0x65", "+0x6b", "+0x3e", "+0x40")
DOMAIN = tuple("".join(bits) for bits in product("01", repeat=4))
BASE, OFFSET, CAPS = 0x12000013, 29, (273, 301)


def check(condition, label):
    if not condition:
        raise ValueError(label)


def probe(source, function, target):
    fn, = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == function]
    loop, = [n for n in fn.body if isinstance(n, ast.For) and ast.unparse(n.target) == target]
    return loop


def sequence(body, code):
    wanted = [ast.dump(n) for n in ast.parse(code).body]
    found = [ast.dump(n) for n in body]
    check(any(found[i:i + len(wanted)] == wanted for i in range(len(found))), "probe sequence")


def audit(alt_source, store_source):
    """Check actual input writes, entry points and observations without running either probe."""
    full = probe(alt_source, "emulate", "(reserved, separate, pick_primary, add_offset)")
    sequence(full.body, """
uc.mem_write(job, bytes(0x2400))
base, offset, cap0, cap1 = 0x12000013, 29, 273, 301
write(job + 0x40, add_offset, fmt="B")
write(job + 0x20F4, offset)
write(job + 0x65, reserved, fmt="B")
write(job + 0x6B, separate, fmt="B")
write(job + 0x3E, pick_primary, fmt="B")
write(job + 0x2E4, cap0, cap1)
adjusted = base + (offset if add_offset else 0)
run(0x660778, 0x6608B0, r0=base, r3=base, r4=job, r6=job + 0x2000)
""")
    branch, = [n for n in full.body if isinstance(n, ast.If) and ast.unparse(n.test) == "reserved"]
    sequence(branch.body, """
selected_span = cap0 if pick_primary else cap1
first = second = prefix + 16
next_start = round_up(first + selected_span, 32)
regions = [prefix, next_start, next_start + 0xDBC00]
require(read(job + 0x1D8, 3), regions, "reserved JPEG layout")
""")
    sequence(branch.orelse, "regions = None")
    sequence(full.body, """
require(read(job + 0x190, 2), [first, second], "JPEG slot destination fields")
for i, (address, capacity) in enumerate(((first, cap0), (second, cap1))):
    require(read(job + 0x23C4 + 0x18 * i, 4), [address, 0, capacity, 0],
            f"JPEG output descriptor {i}")
""")
    middle = probe(store_source, "emulate_jpeg_completion", "(split, counts)")
    sequence(middle.body, """
put(capture + 0x6B, int(split), 1)
put(capture + 0x20B4, 1, 1)
for off in (0x3E, 0x3F, 0x207C, 0x207D):
    put(capture + off, 1, 1)
for off, cap in ((0x2E4, 0x2000), (0x2E8, 0x1000)):
    put(capture + off, cap)
for off in (0x2EC, 0x2F0):
    put(capture + off, 0xA5A5A5A5)
run(0x660808, end=0x660844, r4=capture, r3=0x11000003, r0=0)
destinations = [get(capture + off) for off in (0x190, 0x194)]
require(destinations, [0x11000010, 0x11002010 if split else 0x11000010],
        "native split or shared destinations")
""")
    return ast.literal_eval(full.iter), ast.literal_eval(middle.iter)


def align(x, step):
    return x + (-x % step)


def layout(bits, caps=CAPS, base=BASE, offset=OFFSET):
    """Model a small positive layout without wrap. None means no region observation."""
    check(bits in DOMAIN and len(caps) == 2 and min(caps) > 0, "layout inputs")
    reserve, split, primary, adjust = map(int, bits)
    start = base + adjust * offset
    if reserve:
        prefix = align(start, 32)
        first = second = prefix + 16
        edge = prefix + align(16 + caps[1 - primary], 32)
        regions = [prefix, edge, edge + 0xDBC00]
    else:
        first = align(start, 16)
        second = first + split * align(caps[0], 16)
        regions = None
    return [first, second], regions


def records(alt, store, inputs):
    bridge = store["jpeg_completion_bridge"]
    check(alt["decoded_sha256"] == store["decoded_sha256"] == bridge["decoded_sha256"] == IMAGE
          and store["firmware_version"] == "1.12"
          and alt["candidate_load_base"] == bridge["code_va_base"] == 0x02000000, "identity")
    span = alt["static"]["ranges"]["jpeg_layout_and_init"]
    check([span["start"], span["end_exclusive"]] == [0x660778, 0x6608B0]
          and [0x660794, 0x660808] in alt["static"]["edges"]["jpeg_destinations"]
          and alt["static"]["literal_reads"][str(0x77F1CC)] == 0xDBC00
          and bridge["boundaries"]["destination_setup"] == [0x660808, 0x660844],
          "recorded intervals")
    full, middle = inputs
    rows = alt["synthetic_a32"]["jpeg_layouts"]
    check(tuple(tuple(row[k] for k in FIELDS) for row in rows) == full, "input flags")
    observed = []
    for row, flags in zip(rows, full):
        bits = "".join(map(str, flags))
        outputs = row["slot_addresses"], row["reserved_region_starts"]
        check(tuple(row["slot_capacities"]) == CAPS and outputs == layout(bits), "recorded layout")
        observed.append(bits)
    check(len(set(observed)) == len(observed) == 4, "four distinct fixtures")
    cases = bridge["connected_cases"]
    check([split for split, _ in middle] == [True, False] and len(cases) == 2, "middle controls")
    controls = []
    for row, (split, counts) in zip(cases, middle):
        addresses = [r["address"] for r in row["requests"]]
        slots, _ = layout(f"0{int(split)}10", (8192, 4096), base=0x11000003, offset=0)
        check(row["split_destinations"] == split and row["injected_codec_counts"] == list(counts)
              and slots == addresses, "middle controls")
        controls.append({"split": split, "request_addresses": list(map(hex, addresses))})
    return observed, controls


def pairs(rows):
    """Each pair differs only on one axis. Group by split for reserve, else by reserve."""
    result = {}
    for a, b in combinations(sorted(rows), 2):
        delta = [i for i in range(4) if a[i] != b[i]]
        if len(delta) == 1:
            i, = delta
            j = 1 if i == 0 else 0
            result.setdefault(f"{BITS[i]} with {BITS[j]}={a[j]}", [a, b])
    return result


def design(observed):
    """Exhaust smaller additions before accepting one witness covering all eight groups."""
    remaining = sorted(set(DOMAIN) - set(observed))
    target = pairs(DOMAIN).keys()
    summary = []
    for k in range(len(remaining) + 1):
        best, winners = 0, []
        for added in combinations(remaining, k):
            groups = pairs([*observed, *added])
            best = max(best, len(groups))
            if groups.keys() == target:
                winners.append((added, groups))
        summary.append({"extra": k, "most_groups": best, "complete_sets": len(winners)})
        if winners:
            added, groups = winners[0]
            return {"search": summary, "one_minimum_addition": list(added), "pairs": groups}
    raise ValueError("missing design")


def capacity_model(observed):
    reserved = [bits for bits in observed if bits[0] == "1"]
    distances = set()
    for bits in reserved:
        slots, (prefix, next_start, _) = layout(bits)
        distances.add(next_start - slots[0])
        other = bits[:2] + str(1 - int(bits[2])) + bits[-1]
        check(layout(bits) == layout(other) and slots[0] == prefix + 16, "span collision")
    distance, = distances
    low, high = distance - 31, distance
    # Exhaust the inverse interval and both immediate neighbours at a fixed prefix.
    candidates = [c for c in range(1, high + 2)
                  if layout("1100", (CAPS[0], c))[1][1] - layout("1100")[0][0] == distance]
    check(candidates == list(range(low, high + 1)), "inverse interval")
    edge_cases = {}
    for c in (low - 1, low, high, high + 1):
        slots, regions = layout("1100", (CAPS[0], c))
        edge_cases[str(c)] = regions[1] - slots[0]
    trial = (CAPS[0], high + 1)
    example = {}
    for bits in ("1100", "1110"):
        slots, regions = layout(bits, trial)
        example[bits] = {"slots": list(map(hex, slots)), "regions": list(map(hex, regions))}
    return {"distance_from_prefix": distance + 16, "distance_from_slot": distance,
            "span_interval_inclusive": [low, high],
            "span_to_distance_from_slot": edge_cases,
            "recorded_reserved_rows_matching_flipped_choice": reserved,
            "unrun_capacity_pair": list(trial), "unrun_predictions": example}


def analyze():
    raw = {name: (ROOT / name).read_bytes() for name in FILES}
    alt, store = [json.loads(raw[name]) for name in FILES[:2]]
    inputs = audit(*(raw[name] for name in FILES[2:]))
    observed, controls = records(alt, store, inputs)
    return {"scope": "Public records and a no-wrap layout model. No new firmware or camera run.",
            "decoded_sha256_as_reported": IMAGE,
            "input_sha256": {name: sha256(blob).hexdigest() for name, blob in raw.items()},
            "flag_order": list(BITS), "base": hex(BASE), "offset": OFFSET, "capacities": list(CAPS),
            "recorded_from_0x660778": observed, "one_flag_pairs": pairs(observed),
            "separate_0x660808_controls": controls, "model_at_original_capacities": design(observed),
            "reserved_model": capacity_model(observed)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = json.dumps(analyze(), indent=2) + "\n"
    if args.compare:
        check(report.encode() == args.compare.read_bytes(), "snapshot")
    print(report, end="")
