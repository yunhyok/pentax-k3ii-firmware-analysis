"""Compare CPP plane provenance and B2Y readbacks in published K-3 II probes.

Standard library only. The verifier sources are parsed, never imported or run.
SPDX-License-Identifier: GPL-2.0-only
"""
import argparse
import ast
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
NAMES = ("alternate-buffers", "buffer-history", "jpeg-buffers", "cpp-handoff")
FILES = tuple(f"analysis/{n}.json" for n in NAMES) + tuple(
    "verify_" + n.replace("-", "_") + ".py" for n in NAMES)
REGS = [0x20022440, 0x20022450, 0x20022460]


def check(ok, label):
    if not ok:
        raise ValueError(label)


def statements(source):
    tree = ast.parse(source)
    fn, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "emulate"]
    for call in ast.walk(fn):
        if isinstance(call, ast.Call) and ast.unparse(call.func) == "require":
            call.args.pop()  # Ignore assertion descriptions.
    return fn.body


def block(body, kind, target):
    node, = [s for s in body if isinstance(s, kind) and
             ast.unparse(s.test if kind is ast.If else s.target) == target]
    return node


def ordered(body, code):
    rest = iter(map(ast.dump, body))
    for node in ast.parse(code).body:
        check(ast.dump(node) in rest, "probe step: " + ast.unparse(node))


def audit(alt, history, jpeg, cpp):
    a, h, j, c = map(statements, (alt, history, jpeg, cpp))
    loop = block(a, ast.For, "(mask, builder_mode, second_flag, process_gate)")
    ordered(a[:a.index(loop)], """
uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
job, device, sp, ret = 0x10000000, 0x10020000, 0x10038000, 0x1003E000
uc.mem_map(0x20022000, 0x1000)
payload = job + 0xA41C
""")
    ordered(loop.body, """
uc.mem_write(job, bytes(0x17000))
width, height, padding = 19, 7, 11
direct_base, second_base = 0x11000103, 0x11100205
write(job + 0x224, width, height, fmt="H")
write(job + 0x130, padding)
write(job + 0xD8, direct_base)
write(job + 0x20B2, builder_mode, fmt="H")
write(job + 0x20B4, mask, fmt="B")
other = [0x11200003, 0x11300005, 0x11400007]
write(job + 0x160, *other)
write(job + 0x2358, *other)
masked = bool(mask & 0x44)
run(0x6609AC, 0x660D94 if builder_mode else 0x660B20, r0=job)
built_at = job + (0x2358 if builder_mode else 0x160)
built = plane_layout(direct_base, width * height, padding)
require(read(built_at, 3), built)
initial = built if masked == bool(builder_mode) else other
run(0x654218, 0x654414, r0=job, r1=13, r2=second_base)
second = plane_layout(second_base, width * height, padding)
require(read(job + 0x2198, 3), second)
write(job + 0x59, second_flag, fmt="B")
if not process_gate:
    write(payload + 0x84, 0, fmt="B")
run(0x659790, 0x659810, r4=job, r5=job + 0x2000, r8=job + 0x2354)
require(read(payload + 0x2C, 3), initial)
require(uc.mem_read(job + 0x7F, 1)[0], int(masked))
pass_count = 2 if second_flag else 1
require(read(sp + 0x20), [pass_count])
""")
    passes = block(loop.body, ast.For, "index")
    check(ast.unparse(passes.iter) == "range(pass_count)", "pass range")
    ordered(passes.body, """
run(0x57BCE4, 0x57BCF4 if process_gate else 0x57C000)
if not process_gate:
    continue
run(0x57BDF8, 0x57BE60)
expected = second if index else initial
require(read(payload + 0x2C, 3), expected)
run(0x58BC84, 0x58BDC8, r4=device, fp=payload)
mmio = [read(address)[0] for address in (0x20022440, 0x20022450, 0x20022460)]
require(mmio, [address & ~7 for address in expected])
passes.append({"index": index, "planes": expected, "b2y_first_slot": mmio})
""")
    calls = [n for n in ast.walk(loop) if isinstance(n, ast.Call)]
    writes = [ast.unparse(n.args[0]) for n in calls if ast.unparse(n.func) in ("write", "uc.mem_write")]
    targets = ast.parse("""(job, job+0x224, job+0x130, job+0xD8, job+0x20B2, job+0x20B4,
                            job+0x160, job+0x2358, job+0x59, sp+0x34, sp+0x40, payload+0x84, sp+4)""",
                        mode="eval")
    check(sorted(writes) == sorted(map(ast.unparse, targets.body.elts))
          and not any(ast.unparse(n.func) in ("Uc", "uc.mem_map", "uc.hook_add") for n in calls),
          "case memory setup")
    append, = [n.value for n in loop.body if isinstance(n, ast.Expr)
               and isinstance(n.value, ast.Call) and ast.unparse(n.value.func) == "cpp_cases.append"]
    values = {k.value: v for k, v in zip(append.args[0].keys, append.args[0].values)}
    check(ast.dump(values["initial_address_source"]) == ast.dump(ast.parse(
        '"job+0x2354" if masked else "job+0x160"', mode="eval").body), "source label")

    ordered(ast.parse(history).body, """
ORDINARY = (0x2140, 0x21E8, 0x2204)
MASKED = (0x2354, 0x238C, 0x23A8)
""")
    routes = block(h, ast.For, "(before, after)")
    ordered(h[:h.index(routes)], """
primary_base, masked_base, next_base = 0x81000013, 0x82000013, 0x83000013
allocate(4, 0)
ordinary = planes(job, ORDINARY)
require(read(job + 0x160, 3), ordinary[0])
allocate(17, 2)
alternate = planes(job, MASKED)
require(planes(job, ORDINARY), ordinary)
write(job + ORDINARY[0] + 4, ordinary[0][0])
write(job + MASKED[0] + 4, alternate[0][0])
payload = job + 0xA41C
write(sp + 4, payload)
""")
    ordered(routes.body, """
write(job + 0x20B4, before, fmt="B")
run(0x659790, 0x659810, r4=job, r5=job + 0x2000, r8=job + MASKED[0])
require(read(payload + 0x2C, 3), alternate[0])
run(0x65DD90, 0x65DD14, r5=job + 0x2000)
require(read(job + 0x20B4, fmt="B"), [after])
run(0x659790, 0x659810, r4=job, r5=job + 0x2000, r8=job + MASKED[0])
require(read(payload + 0x2C, 3), ordinary[0])
""")
    ordered(ast.parse(jpeg).body, "B2Y_DEST = (0x20022440, 0x20022450, 0x20022460)")
    ordered(j, """
src = (0x81003000, 0x82004000, 0x83005000)
write(job + 0x160, *src)
write(sp + 4, job + 0xA41C)
run(0x6597E0, 0x659804, r4=job)
run(0x58BC84, 0x58BDC8, r4=device, fp=job + 0xA41C)
require(tuple(map(read, B2Y_DEST)), src)
run(0x659AC8, 0x659AEC, r4=job)
require(tuple(read(job + 0x2144 + 4 * i) for i in range(3)), src)
""")
    codec = block(j, ast.For, "(stream, (base, length))")
    ordered(codec.body, """
run(0x53D880, 0x53D8F0, sb=descriptor, r4=device)
expected = tuple(address & ~15 for address in (*planes, base))
require(tuple(map(read, JPEG_IO)), expected)
""")
    blend = block(c, ast.For, "(mask, second, blend_mode)")
    ordered(blend.body, """
normal, masked, alternate = (job + i for i in (0x2140, 0x2354, 0x2194))
second_planes = [0x13000100, 0x13000200, 0x13000300]
write(alternate + 4, *second_planes)
if second:
    write(sp + 4, cpp)
    run(0x57BDF8, 0x57BE60, r8=1)
    require(read(cpp + 0x2C, 3), second_planes)
    run(0x58BC84, 0x58BDC8, r4=device, fp=cpp)
    require([read(i)[0] for i in (0x20022440, 0x20022450, 0x20022460)], second_planes)
""")
    return [ast.literal_eval(node.iter) for node in (loop, routes, blend)]


def static_checks(alt, history, jpeg, cpp, source):
    """Compare reported ranges. Decode only the public verifier's expected mask fields."""
    for record in (alt, history, jpeg, cpp):
        check(record["decoded_sha256"] == IMAGE and
              record.get("candidate_load_base", record.get("base")) == 0x02000000, "identity")
    a, j, c = [s["static"] for s in (alt, jpeg, cpp)]
    b2y = a["ranges"]["b2y_program_planes"]
    scaler = a["ranges"]["ordinary_scaler_source"]
    check(b2y == j["ranges"]["b2y_output_programming"]
          and [b2y["start"], b2y["end_exclusive"]] == [0x58BC84, 0x58BDC8], "B2Y range")
    check(scaler == j["ranges"]["b2y_scaler_source_descriptor"]
          == history["range_hashes"]["cpp_ordinary_descriptor"]
          and [scaler["start"], scaler["end_exclusive"]] == [0x659AC8, 0x659AEC], "scaler range")
    check(jpeg["buffer_layout"]["b2y_mmio_first_slot_by_plane"] == REGS, "register list")
    verify, = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
               and n.name == "verify_static"]
    ordered(verify.body, "check_words(data, WORDS)")
    words, = [ast.literal_eval(n.value) for n in ast.parse(source).body
              if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "WORDS"]
    masks = {}
    for i, reg in enumerate(REGS):
        helper = 0x5506E8 + i * 0x54
        edge = [0x58BDAC + i * 12, helper]
        for record, path in ((a, "cpp_consumer"), (j, "b2y_to_scaler"), (c, "second_cpp_pass")):
            check(edge in record["edges"][path], "B2Y call")
        check(all(r["literal_reads"][str(helper + 8)] == reg for r in (a, j)), "B2Y literal")
        site = helper + 4
        word = words[site]
        # A32 immediate BIC, no rotate. This is a harness expectation, not a new binary read.
        check(site in a["instruction_offsets"] and (word >> 25) & 7 == 1
              and (word >> 21) & 15 == 14 and (word >> 8) & 15 == 0
              and word & 255 == 7, "static mask")
        masks[hex(site)] = word & 255
    return {"b2y_sha256_as_reported": b2y["sha256"], "scaler_sha256_as_reported": scaler["sha256"],
            "expected_clear_masks_in_verifier": masks}


def planes(base):
    # For these small inputs every preceding boundary is aligned, so round increments separately.
    def blocks(n):
        return 32 * ((n + 31) // 32)

    pad = blocks(3 * 11)
    y = blocks(base) + pad
    c1 = y + blocks(19 * 7) + pad
    return [y, c1, c1 + blocks(19 * 7 // 2) + pad]


def matches(pairs):
    return [1 << n for n in range(33)
            if all(x - x % (1 << n) == y for x, y in pairs)]


def compare(alt, history, jpeg, cpp, inputs):
    probes, routes, blends = inputs
    rows = alt["synthetic_a32"]["cpp_cases"]
    keys = ("mask_byte", "layout_builder_mode", "second_pass_flag", "process_gate")
    check(tuple(tuple(r[k] for k in keys) for r in rows) == probes and len(rows) == 8, "CPP inputs")
    built, seeded = planes(0x11000103), [0x11200003, 0x11300005, 0x11400007]
    groups = {"built": {"direct": [], "masked": []}, "seeded": {"direct": [], "masked": []}}
    previous, repeated, skipped, pairs = None, [], [], []
    for n, (row, (mask, mode, second, gate)) in enumerate(zip(rows, probes), 1):
        masked = bool(mask & 0x44)
        selected = "masked" if masked else "direct"
        check(row["initial_address_source"] == ("job+0x2354" if masked else "job+0x160"), "label")
        fields = {0x160: seeded, 0x2358: seeded}
        fields[0x2358 if mode == 1 else 0x160] = built
        first = fields[0x2358 if masked else 0x160]
        passes = row["passes_entering_output_branch"]
        count = 1 + int(second != 0)
        check(row["pass_count"] == count and row["second_pass_marker"] == count - 1
              and len(passes) == (count if gate else 0), "gate or pass count")
        if gate:
            groups["built" if first == built else "seeded"][selected].append(n)
        else:
            skipped.append(n)
        for i, p in enumerate(passes):
            expected = first if i == 0 else planes(0x11100205)
            actual = p["b2y_first_slot"]
            check(p["index"] == i and p["planes"] == expected, "payload triplet")
            check(actual == [x - x % 8 for x in expected], "B2Y readback")
            if actual == previous:
                repeated.append([n, i])
            previous = actual
            pairs.extend(zip(expected, actual))

    h = history["synthetic_a32"]
    direct, masked = h["ordinary_slot4_planes"][0], h["masked_slot17_planes"][0]
    check(tuple((r["initial_mask"], r["completion_mask"]) for r in h["mask_routes"]) == routes,
          "route inputs")
    check(len(direct) == len(masked) == 3 and all(b - a == 0x1000000 for a, b in zip(direct, masked))
          and all(r["ordinary_planes"] == direct and r["masked_planes"] == masked
                  for r in h["mask_routes"]), "separate backings")
    src = jpeg["replay"]["b2y_to_scaler_planes"]
    check(src == [0x81003000, 0x82004000, 0x83005000], "JPEG probe source")
    extras = list(zip(src, src))
    blend_rows = cpp["synthetic_a32"]["handoff_cases"]
    check(tuple((r["mask_byte"], r["second_cpp_pass"], r["injected_blend_mode"])
                for r in blend_rows) == blends, "handoff inputs")
    for _, flag, _ in blends:
        if flag:
            extras.extend((p, p) for p in (0x13000100, 0x13000200, 0x13000300))
    codec = []
    streams = jpeg["replay"]["synthetic_streams"]
    check(len(streams) == 2 and [r["stream"] for r in streams] == [0, 1], "JPEG streams")
    for row in streams:
        pins = row["planes"] + [row["destination"]]
        check(len(pins) == 4 and row["programmed_mmio"] == [v - v % 16 for v in pins], "JPEG register values")
        codec.extend(zip(pins, row["programmed_mmio"]))
    return {"case_numbers_from_one": groups, "gate_closed_cases": skipped,
            "built_planes": list(map(hex, built)), "seeded_planes": list(map(hex, seeded)),
            "buffer_history": {"mask_pairs": [list(p) for p in routes],
                               "slot4": list(map(hex, direct)), "slot17": list(map(hex, masked))},
            "alternate_passes": len(pairs) // 3,
            "equal_to_previous_readback_case_and_zero_based_pass": repeated,
            "alternate_alignment_bytes": matches(pairs),
            "b2y_with_handoff_and_direct_controls": {
                "comparisons": len(pairs + extras), "alignment_bytes": matches(pairs + extras)},
            "separate_jpeg_codec": {"comparisons": len(codec), "alignment_bytes": matches(codec)}}


def predictions():
    """Separate the four first-pass cases by varying the base and using two distinct seeds."""
    cases = []
    for mode in (0, 1):
        base = 0x11000103 + mode * 0x10000
        fields = [[p + suffix for p in (0x11200000, 0x11300000, 0x11400000)]
                  for suffix in (0x1F, 0x3F)]
        fields[mode] = planes(base)
        for i, src in enumerate(fields):
            cases.append({"builder_mode": mode, "base": hex(base), "mask": hex(i * 4),
                          "payload": list(map(hex, src)),
                          "b2y_if_8": [hex(x - x % 8) for x in src]})
    check(len({tuple(r["b2y_if_8"]) for r in cases}) == 4, "four distinct controls")
    return cases


def analyze():
    blobs = [(ROOT / path).read_bytes() for path in FILES]
    inputs = audit(*blobs[4:])
    records = [json.loads(b) for b in blobs[:4]]
    return {"scope": "Published assertions, readbacks and conditional models only. "
                     "No new firmware run, write trace or camera observation.",
            "decoded_sha256_as_reported": IMAGE,
            "input_sha256": {p: sha256(b).hexdigest() for p, b in zip(FILES, blobs)},
            "shared_evidence": static_checks(*records, blobs[4]),
            "comparison": compare(*records, inputs), "unrun_first_pass_controls": predictions()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = json.dumps(analyze(), indent=2) + "\n"
    if args.compare:
        check(report.encode() == args.compare.read_bytes(), "snapshot")
    print(report, end="")
