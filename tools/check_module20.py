"""Compare public preparation and module 20 probes without loading firmware.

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
NAMES = ("capture-prepare", "mode-reachability", "masked-scaler", "buffer-history")


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def probes(code, expected):
    """Match selected expressions in source order, without executing the harness."""
    tree = ast.parse(code)
    emu, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "emulate"]
    nodes = sorted((n for n in ast.walk(emu) if isinstance(n, (ast.expr, ast.Assign))),
                   key=lambda n: (n.lineno, n.col_offset))
    available = iter(map(ast.dump, nodes))
    for stmt in ast.parse(expected).body:
        node = stmt.value if isinstance(stmt, ast.Expr) else stmt
        check(ast.dump(node) in available, f"probe missing or reordered: {ast.unparse(node)}")


def audit(sources):
    cap, modes, scaler, history = sources
    probes(cap, """
run(0x6552B0, capture, kind)
get(capture + 0x20B4, 1)
""")
    probes(modes, """
prepare(mode)
write(job + 0x20B2, kind, 2)
run(0x65FEA8, r0=job)
prepare(0)
write(job + 0x20B4, before, 1)
run(0x65DC34, r0=job, r1=20)
""")
    probes(scaler, """
module20 = job + 0x16324
linked = [job + 0x2000 * (i+1) for i in range(4)]
write(obj + 0x20C4, linked[min(i+1,3)])
write(obj + 0x13C, 0x13000000 + 0x1000 * i)
write(job + 0x20D0, linked[0])
write(job + 0x2080, 1, fmt="B")
read(job + 0x1F8, 3)
write(job + 0x20B4, mask, fmt="B")
run(0x65A948, 0x65AAD8, r4=job, r5=job+0x2000, r6=job+0x200)
(0x44, 0x48, 0x50, 0x4C)
(0x2C, 0x24, 0x28)
run(0x65DC34, r0=job, r1=20)
run(0x65962C, 0x659678, r4=job, r5=job+0x2000)
""")
    tree = ast.parse(scaler)
    emu, = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "emulate"]
    loop, = [n for n in emu.body if isinstance(n, ast.For)
             and ast.unparse(n.target) == "(mask, source_base, after)"]
    seeds = [n for n in ast.walk(emu) if isinstance(n, ast.Constant) and n.value == 0x2080]
    check(len(seeds) == 1 and seeds[0].lineno < loop.lineno, "single flag preset before both cases")
    check([v[0] for v in ast.literal_eval(loop.iter)] == [4, 64], "seed order")
    words, = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
              and ast.unparse(n.targets[0]) == "WORDS"]
    # Decode only the immediate displacement of positive A32 word loads in the published checks.
    loads = [words[x] for x in (0x71BF10, 0x7B2130, 0x65AACC, 0x65AAB4, 0x65AAC0)]
    check(all(x & 0x0FF00000 == 0x05900000 for x in loads)
          and [x & 0xFFF for x in loads] == [0x204, 0x13C, 0x1F8, 0x1FC, 0x200], "plane offsets")
    probes(history, """
jobs = [0x10000000 + i * 0x18000 for i in range(4)]
read(job + 0x94, 19)
write(job + 0x20B4, before, fmt="B")
run(0x65DD90, 0x65DD14, r5=job + 0x2000)
write(recipe9_job + 0x20B4, 0x40, fmt="B")
run(0x65DD90, 0x65DD14, r5=recipe9_job + 0x2000)
allocate(4, 0, recipe9_job)
""")


def layout(stride, size):
    """Use offsets from the synthetic root. Compare byte intervals, not pointer values."""
    bases = [i * stride for i in range(5)]
    controls = [(0, 0x2080, 1), (0, 0x20B4, 1), (0, 0x20D0, 4)]
    controls.extend((i, 0x20C4, 4) for i in range(1, len(bases)))
    planes = [base + off for base in bases[1:] for off in (0x13C, 0x204)]
    planes.extend([0x1F8, 0x1FC, 0x200])
    planes.extend(0x16324 + off for off in (0x44, 0x48, 0x50, 0x4C, 0x2C, 0x24, 0x28))
    fields = [set(range(p, p + 4)) for p in planes]
    check(all(a.isdisjoint(b) for a, b in combinations(fields, 2)), "plane field overlap")
    aliases = []
    for owner, offset, width in controls:
        address = bases[owner] + offset
        touched = set(range(address, address + width))
        check(all(touched.isdisjoint(field) for field in fields), "control/plane overlap")
        for other, base in enumerate(bases):
            if other == owner:
                continue
            for slot in range(19):
                p = base + 0x94 + 4 * slot
                overlap = touched.intersection(range(p, p + 4))
                if overlap:
                    aliases.append([owner, hex(offset), other, slot, len(overlap)])
    return {"stride": hex(stride), "object_count": len(bases),
            "overlapping_extent_pairs": sum(b - a < size for a, b in combinations(bases, 2)),
            "owner_offset_other_slot_shared_bytes": aliases,
            "distinct_plane_fields_disjoint_from_controls": len(fields)}


def compare(cap, modes, scaler, history):
    check(all(d["decoded_sha256"] == IMAGE for d in (cap, modes, scaler, history)), "image ID")
    static = modes["static"]
    region = static["ranges"]["module20_completion_mask"]
    check(region == scaler["static"]["ranges"]["module20_mask_transition"]
          == history["range_hashes"]["module20_mask_update"]
          and (region["start"], region["end_exclusive"]) == (0x65DD90, 0x65DDB8),
          "completion range")
    whole = cap["replay"]["whole_prepare"]
    producer = static["ranges"]["mask_producer"]["start"]
    check(producer == static["words"][str(0xA684E0 + 0x74)] - cap["image_base"]
          == whole["targets_in_order"][whole["slots_in_order"].index(0x74)], "producer")
    row, = [r for r in whole["returned_cases"] if r["job_kind"] == 11]
    path = row["call_path"]
    targets = whole["targets_in_order"]
    check(path == targets[:3] + targets[11:-1] + [0x654EBC, 0x654EB8]
          and path.count(producer) == 1 and row["mask"] == 0x40, "return path")
    grid = modes["original_a32"]
    flags = {r["job_mode"]: r["flags_2080_2081_2082"][0] for r in grid["mode_and_second_pass"]}
    check([flags[m] for m in (0, 5, 7, 11)] == [0, 1, 1, 1], "mode flags")
    rows = grid["mask_cases"]

    def key(r):
        return r["job_mode"], r["layout_kind"], r["capture_enum"]

    check(sorted(map(key, rows)) == list(product((0, 5, 7, 11), range(3), (0, 3))), "grid")
    transitions = {r["before"]: r["after"] for r in grid["module20_completion_cases"]}
    routes = history["synthetic_a32"]["mask_routes"]
    cases = scaler["synthetic_a32"]["module20_cases"]
    check([r["mask"] for r in cases] == [4, 64] == [r["initial_mask"] for r in routes],
          "seeded masks")
    candidates = {}
    for case, route in zip(cases, routes):
        seed = case["mask"]
        matching = [key(r) for r in rows if r["mask"] == seed]
        retained = [x for x in matching if flags[x[0]] == 1]
        candidates[hex(seed)] = {"mask_matches": len(matching), "also_2080_eq_1": len(retained),
                                 "remaining_modes": sorted({x[0] for x in retained}),
                                 "excluded_mode_layout_enum": [list(x) for x in matching if x not in retained]}
        check(transitions[seed] == case["updated_mask"] == route["completion_mask"], "completion")
        check(len(set(case["source_bases"])) == 4, "source count")
    check(set(cases[0]["source_bases"]).isdisjoint(cases[1]["source_bases"]), "source control")
    check(cases[0]["module20_destinations_and_cpp_bases"] ==
          cases[1]["module20_destinations_and_cpp_bases"], "destination control")
    check(history["synthetic_a32"]["recipe9_fixture"]["completion_mask"] == transitions[row["mask"]],
          "recipe 9")
    size = history["words"]["0x5a133c"]
    check(size == 0x16470, "reference extent")
    return {"completion_region": region,
            "prepare11": {"producer": hex(producer), "position_1_based": path.index(producer) + 1,
                          "virtual_entries": len(path) - 2,
                          "later_entries_including_tail": list(map(hex, path[path.index(producer)+1:]))},
            "producer_grid_rows": len(rows), "compatible_inputs_only": candidates,
            "flag_2080": "Preset once before both cases. Not sampled again at module setup.",
            "destination_triplet_equal_across_distinct_source_sets": True,
            "reference_extent": hex(size), "scaler": layout(0x2000, size),
            "buffer_history_extent_pairs": sum((j-i) * 0x18000 < size
                                                for i, j in combinations(range(4), 2)),
            "scope": "Published records and synthetic address arithmetic only. "
                     "Completion inputs were seeded separately. Object continuity remains unverified."}


def analyze():
    paths = [ROOT / "analysis" / (name + ".json") for name in NAMES]
    paths += [ROOT / ("verify_" + name.replace("-", "_") + ".py") for name in NAMES]
    raw = [path.read_bytes() for path in paths]
    audit(raw[4:])
    return {"decoded_sha256_as_reported": IMAGE,
            "input_sha256": {str(p.relative_to(ROOT)): sha256(b).hexdigest() for p, b in zip(paths, raw)},
            **compare(*map(json.loads, raw[:4]))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = analyze()
    if args.compare:
        check(report == json.loads(args.compare.read_bytes()), "snapshot")
    print(json.dumps(report, indent=2))
