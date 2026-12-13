"""Compare separate public K-3 II menu and settings fixtures, without firmware.

The matches below are projections of recorded fields, never a joined execution.
SPDX-License-Identifier: GPL-2.0-only
"""

import argparse
import ast
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
NAMES = ("color-ui", "ui-resources", "settings-storage", "ui-dispatch",
         "superresolution-menu", "menu-events")
COLOR, RAW, PIXEL = 0x15C, 0x97, 0x98
# verify_settings_storage.py writes 0 to cfg+0x23c8 immediately before
# the setter and checks bank 0 in both calls. Neither is a JSON case field.
SAVE_INDEX, SAVE_BANK = 0, 0


def require(condition, label):
    if not condition:
        raise ValueError(label)


@dataclass(frozen=True)
class Menu:
    row: str
    key: int
    index: int
    bank: int
    initial: int
    choice: int | None
    pending: int
    ram: int
    written: bool


def menu_rows(color, raw):
    result = []
    for i, r in enumerate(color["original_a32"]["lifecycle_cases"], 1):
        chosen, initial, action = r["chosen"], r["initial"], r["action"]
        require(initial in (0, 1) and chosen in (0, 1, None) and action in (3, 6, 17), "color inputs")
        pending = initial if chosen is None else chosen
        write = action in (6, 17)
        ram = pending if write else initial
        require((r["notify"], r["live_byte_writes"], r["mirror_byte_writes"]) ==
                (0xC2 if action == 6 else 0xC1, int(write), int(write)), "color stores or notice")
        require((r["pending_after_action"], r["saved"], r["pending_after_reopen"]) ==
                (pending, ram, ram), "color pending, RAM or reload")
        result.append(Menu(f"C{i}", COLOR, r["active_index"], r["storage_bank"],
                           initial, chosen, pending, ram, write))

    screen = raw["screen"]
    widgets = {r["label"]: r["widget_id"] for r in raw["resources"]}
    choices = [widgets["PEF"], widgets["DNG"]]
    for i, r in enumerate(raw["original_a32"]["event_cases"], 1):
        chosen = choices.index(r["selected_widget"])
        initial = r["initial"]
        addressed = r["apply_item"] == screen["item_id"]
        write = addressed and r["apply_event"] in screen["commit_events"]
        ram = chosen if write else initial
        pending = ram if addressed else chosen
        require(initial in (0, 1) and r["departed_widget"] == choices[1 - chosen], "RAW selection")
        require((r["profile_committed"], r["stored_value"], r["pending_after"]) ==
                (write, ram, pending), "RAW stores or restore")
        result.append(Menu(f"R{i}", RAW, r["active_index"], r["storage_bank"],
                           initial, chosen, pending, ram, write))

    for row in result:
        banks = (color["configuration"]["banks"] if row.key == COLOR else
                 raw["configuration"]["banks_by_active_index"])
        require(0 <= row.index < len(banks) and row.bank == banks[row.index], "menu bank")
    require(len(result) == 20 and len(color["original_a32"]["lifecycle_cases"]) == 8, "menu coverage")
    return result


def check_fixture(source):
    """Check the public save loop statically. Do not import or execute the harness."""
    tree = ast.parse(source)
    loops = [n for n in ast.walk(tree) if isinstance(n, ast.For)
             and ast.unparse(n.target) == "(name, a, b, key, initial, value, status, mixed)"]
    require(len(loops) == 1, "save case loop")
    loop = loops[0]
    require(len(ast.literal_eval(loop.iter)) == 11, "save case count")
    # The active index is outside the copied settings span. Check its write
    # and the following setter/observer assertions consecutively in this loop.
    statements = loop.body
    start = [i for i, x in enumerate(statements) if isinstance(x, ast.Expr)
             and isinstance(x.value, ast.Call) and ast.unparse(x.value.func) == "write"]
    require(len(start) == 1, "active index assignment")
    i, = start
    group = statements[i:i + 4]
    require(len(group) == 4 and all(isinstance(x, ast.Expr) and isinstance(x.value, ast.Call)
                                   and not x.value.keywords for x in group), "setter sequence")
    write, clear, run, check = (x.value for x in group)
    require([ast.unparse(x.func) for x in (write, clear, run, check)] ==
            ["write", "writes.clear", "run", "require"] and not clear.args, "setter calls")
    require([ast.unparse(x) for x in write.args] == [f"cfg + {0x23C8}", str(SAVE_INDEX), "'B'"],
            "active index fixture")
    require([ast.unparse(x) for x in run.args] == [str(0x700E84), "cfg", "key", "value", "255"],
            "setting call arguments")
    expected = f"[[cfg + 20, key, value, {SAVE_BANK}], [MIRROR, key, value, {SAVE_BANK}]]"
    require([ast.unparse(x) for x in check.args[:2]] == ["writes", expected], "both store arguments")
    return {"active_index": SAVE_INDEX, "bank": SAVE_BANK, "setter": hex(ast.literal_eval(run.args[0]))}


def check_saves(storage):
    """Derive request addresses from metadata selection, independently of main selection."""
    a, b = (0x02000000 + sector * storage["sector_bytes"] for sector in storage["settings_sector_indices"])
    rows = storage["original_a32"]["connected_save_cases"]
    require(len(rows) == len({r["name"] for r in rows}) == 11, "save coverage")
    hashes = defaultdict(list)
    for r in rows:
        source, target = (a, b) if r["selected"] == 1 else (b, a)
        require(r["selected"] in (0, 1) and r["source"] == source and
                r["main_selected"] == (0 if r["main_marker_fallback"] else r["selected"]), "selectors")
        require(r["key"] in (COLOR, RAW) and r["ram_setting_writes"] == 2, "save fixture stores")
        changed = r["initial"] != r["value"]
        requests = r["sector_requests"]
        require(len(requests) == int(changed) and
                r["counter_after"] == (r["counter_before"] + changed) % 2**32 and
                r["returned"] == (r["boundary_status"] if changed else 0), "save result")
        if requests:
            req, = requests
            require(req["destination"] == target and req["halfwords"] * 2 == storage["sector_bytes"]
                    and req["metadata_counter"] == r["counter_after"], "sector request")
            hashes[req["staged_sha256"]].append(r)
    # Same requested data digest, setting, generation and return need not imply the same destination.
    group, = [g for g in hashes.values() if len({r["source"] for r in g}) > 1]
    require({(r["key"], r["initial"], r["value"], r["counter_before"], r["counter_after"])
             for r in group} == {(COLOR, 0, 1, 5, 6)}, "shared digest inputs")
    require({(r["sector_requests"][0]["destination"], r["returned"]) for r in group} ==
            {(a, 0), (b, 0), (b, 1), (b, 2), (b, 3)}, "destination and status controls")
    return {
        "same_staged_sha256": group[0]["sector_requests"][0]["staged_sha256"],
        "same_key_initial_value_before_after": [COLOR, 0, 1, 5, 6],
        "destination_and_return": {r["name"]: [hex(r["sector_requests"][0]["destination"]),
                                               r["returned"]] for r in group},
    }


def compare(menus, saves):
    """Each pair is counted once per projection. A missing choice never matches."""
    pairs = list(product(menus, saves))
    by_key = [(m, s) for m, s in pairs if m.key == s["key"]]
    inputs = [(m, s) for m, s in by_key if m.initial == s["initial"]]
    projections = {}
    ids = {}
    for field in ("choice", "pending", "ram"):
        found = [(m, s) for m, s in inputs if getattr(m, field) == s["value"]]
        ids[field] = {(m.row, s["name"]) for m, s in found}
        projections[field] = {
            "pairs": len(found),
            "save_side_requested": sum(bool(s["sector_requests"]) for _, s in found),
            "requested_but_menu_did_not_write": sum(
                bool(s["sector_requests"]) and not m.written for m, s in found),
        }
    # Only the RAM projection is refined below. The save fixture always calls
    # the setter, also for two same-value trials without a sector request.
    bank = [(m, s) for m, s in inputs if m.bank == SAVE_BANK and m.ram == s["value"]]
    stores = [(m, s) for m, s in bank if m.written and s["ram_setting_writes"] == 2]
    matches = defaultdict(list)
    for m, s in stores:
        matches[m.row].append(s["name"])
    return {
        "cross_product": len(pairs), "key": len(by_key), "key_initial": len(inputs),
        "key_initial_and": projections,
        "choice_only_vs_pending": sorted([list(p) for p in ids["choice"] - ids["pending"]]),
        "pending_only_vs_choice": sorted([list(p) for p in ids["pending"] - ids["choice"]]),
        "pending_only_vs_ram": sorted([list(p) for p in ids["pending"] - ids["ram"]]),
        "ram_only_vs_pending": sorted([list(p) for p in ids["ram"] - ids["pending"]]),
        "ram_and_bank": len(bank),
        "ram_bank_and_both_stores": {
            "pairs": len(stores), "menu_rows": len(matches),
            "save_rows": len({s["name"] for _, s in stores}),
            "save_side_requested": sum(bool(s["sector_requests"]) for _, s in stores),
            "by_menu_row": dict(matches),
        },
        "also_same_active_index": [[m.row, s["name"]] for m, s in stores if m.index == SAVE_INDEX],
    }


def location_model(color, raw, pixel, storage):
    """Compare mirror offsets if the documented field layout is held fixed."""
    c, r, p = color["configuration"], raw["configuration"], pixel["profile_setting"]
    block = storage["regions"][0]
    require(block["sector_offset"] == 0 and block["bytes"] == 0x23B4, "main settings span")
    positions = {}
    for cfg, key, offset, banks, live in (
        (c, COLOR, c["setting_offset_within_bank"], c["banks"], c["live_bank_base_offset"]),
        (r, RAW, r["byte_offset_in_bank"], r["banks_by_active_index"], r["live_bank_base_offset"]),
        (p, PIXEL, p["bank_byte_offset"], p["banks_by_active_index"], p["primary_base_object_offset"]),
    ):
        active = cfg["active_index_object_offset" if key == PIXEL else "active_index_offset"]
        require(cfg["id"] == key and offset == 0x588 + key and cfg["bank_stride"] == 1048
                and live + block["bytes"] == active == 0x23C8, "field layout")
        require(banks == ([0, 0, 2, 3, 4, 5, 6, 7] if key != PIXEL else list(range(8))), "bank map")
        locations = [offset + bank * cfg["bank_stride"] for bank in banks]
        require(max(locations) < block["bytes"], "main block bounds")
        positions[hex(key)] = [hex(n) for n in locations]
    signatures = list(zip(*positions.values(), strict=True))
    return {
        "condition": "Observe the addressed mirror byte offsets at one common active index. "
                     "No assumption of a Pixel Shift sector save or an actual change of value.",
        "mirror_offsets_by_active_index": positions,
        "distinct_color_raw_pairs": len({s[:2] for s in signatures}),
        "distinct_pixel_shift_alone": len({s[2] for s in signatures}),
        "distinct_triples_with_pixel_shift": len(set(signatures)),
        "profile_live_range_half_open": [hex(0x14), hex(0x14 + block["bytes"])],
        "active_index_offset": hex(c["active_index_offset"]),
    }


def separate_controls(color, raw, dispatch, pixel, custom):
    """Keep a parent action, setting keys and selector outputs in distinct namespaces."""
    parent = color["original_a32"]["parent_route"]
    replay = dispatch["replay"]
    d = replay["dispatch"]
    busy, empty = d["parent_notification_cases"]
    require(parent["widget"] == dispatch["static"]["ui_mapping"]["parent_widget"] and
            parent["logical_action"] == replay["config_key"] == 0x1D, "parent route")
    require(busy["pending_unchanged"] and not empty["pending_unchanged"] and
            busy["wake_flags"] == empty["wake_flags"] == [2, 0x800] and
            busy["pending"]["target"] == 0x55 and empty["pending"]["target"] ==
            parent["notified_detail_id"] == 0xB4 and empty["pending"]["action"] == 0x1D and
            empty["pending"] == d["task_copy_reset"]["active"], "dispatch records")
    raw_case, = [x for x in raw["original_a32"]["event_cases"] if x["apply_event"] == 0x1D]
    px, = [x for x in pixel["numeric"]["menu_cases"] if x["commit_event"] == 0x1D]
    require((raw_case["active_index"], raw_case["storage_bank"], raw_case["stored_value"]) ==
            (1, 0, 1) and (px["active_index"], px["bank"], px["stored"], px["job_mode"]) ==
            (1, 1, 1, 11), "action 29 controls")
    rows = custom["numeric"]["mode_events"]
    require(len(rows) == 11 and custom["configuration"]["parameter_id"] == 0x39 and
            all((x["event"], x["selector"], x["name"]) == (y["event"], y["selector"], y["name"])
                for x, y in zip(rows, custom["rows"], strict=True)), "Custom Image controls")
    return {
        "parent_action_and_unrelated_filter_key": parent["logical_action"],
        "same_wake_flags": busy["wake_flags"],
        "pending_targets_busy_empty": [busy["pending"]["target"], empty["pending"]["target"]],
        "same_action_raw_and_pixel_shift_banks": [raw_case["storage_bank"], px["bank"]],
        "custom_image_parameter": custom["configuration"]["parameter_id"],
        "custom_image_binary_selector_examples": {x["name"]: x["selector"] for x in rows
                                                  if x["selector"] in (0, 1)},
    }


def analyze():
    files = [ROOT / "analysis" / f"{name}.json" for name in NAMES]
    scripts = [ROOT / f"verify_{name.replace('-', '_')}.py" for name in NAMES]
    color, raw, storage, dispatch, pixel, custom = docs = [json.loads(p.read_bytes()) for p in files]
    require(all(d["decoded_sha256"] == IMAGE for d in docs), "recorded image identities")
    menus = menu_rows(color, raw)
    return {
        "scope": "Separate public records. No firmware execution, menu-to-save trace or physical I/O.",
        "decoded_sha256_from_records": IMAGE,
        "public_sha256": {p.name: sha256(p.read_bytes()).hexdigest() for p in files + scripts},
        "row_ids": "C/R are 1-based lifecycle_cases/event_cases rows. Choice excludes absent events.",
        "save_fixture_from_verifier": check_fixture((ROOT / "verify_settings_storage.py").read_bytes()),
        "storage_controls": check_saves(storage),
        "projections": compare(menus, storage["original_a32"]["connected_save_cases"]),
        "separate_controls": separate_controls(color, raw, dispatch, pixel, custom),
        "conditional_layout": location_model(color, raw, pixel, storage),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    report = analyze()
    if args.compare:
        require(report == json.loads(args.compare.read_bytes()), "snapshot differs")
    print(json.dumps(report, indent=2))
