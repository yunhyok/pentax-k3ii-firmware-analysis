"""Trace the colour tables the K-3 II 1.12 still routine uses after Cross Processing selection.

SPDX-License-Identifier: GPL-2.0-only
The original parent routine runs in the supplied image on a synthetic settings
block. Producers that feed neither the colour matrix nor toning return at once.
Predictions use the published tables, the selection model and the listed records.
"""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct

from check_cross_matrix_groups import DATA, SOURCE, require
from check_cross_mode9 import Engine, cc0, products
from check_cross_processing import COORD, CTOR, PRESETS
from check_cross_selection import OUTER, RECIPE_FIELDS, choose
from check_cross_yc_groups import SPACES, yc

PARENT, PICK, STILL, MATRIX, TONING = 0x024BC270, 0x024BB1F0, 0x024BAC88, 0x024C2774, 0x024DE628
CALC_CC0, CALC_YC = 0x024C2598, 0x024C255C
ORDER = (OUTER, PICK, STILL, MATRIX, CALC_CC0, CALC_YC, TONING)
# BL instruction -> target. Two parents call selection, table choice and the still routine in this order.
CALLS = {0x024BC2D8: OUTER, 0x024BC2F4: PICK, 0x024BC320: STILL,
         0x024BCA98: OUTER, 0x024BCAB4: PICK, 0x024BCAD0: STILL,
         0x024BAECC: MATRIX, 0x024BAF14: TONING, 0x024C279C: CALC_CC0, 0x024C27AC: CALC_YC}
# Producers of other image parameters. They need camera state, so they return at once here.
SKIPPED = (0x024BAFF4, 0x024DDDC4, 0x024DC550, 0x024D9D5C, 0x024DC6C4, 0x024D839C, 0x024D8858,
           0x024DF010, 0x024DF5D0, 0x024DF69C, 0x024DF16C)
INTERNAL = range(0x2C, 0xAD, 32)
# Settings block words: saturation, hue or Muted toning, factor selector, Bleach Bypass toning, colour space.
SATURATION, HUE, SELECTOR, BLEACH_TONING, SPACE, CROSS = 0x10, 0x14, 0x18, 0x1C, 0x24, 0xC0
NEUTRAL = {SATURATION: 4, HUE: 4, SELECTOR: 2, BLEACH_TONING: 0}
FLAGS = (0x1B37F, 7)  # "changed since the last call" bytes the still routine reads
# Gain when byte +0x92 of the settings block is set, by word +0x430 of the third argument (0, 1, 2, ...).
GAINS = (256, 279, 304, 332, 362, 395, 431, 470, 512, 512)
# Inputs the earlier sections named for this check.
EXAMPLES = (23, 153, 72, 171, 34, 158, 12, 92, 4, 56, 75, 84, 169, 117)


def model():
    """Return predict(): the tables follow the mode in the settings block, the indices are its words."""
    engine = Engine.load()
    isp = json.loads((DATA / "isp-paths.json").read_text(encoding="utf-8"))
    require(engine.tables["decoded_sha256"] == isp["decoded_sha256"] == SOURCE, "source identity")
    rule, tables = isp["CC0_coefficient_math"]["factor"], engine.tables
    bank, _ = products(engine)
    entries = {entry["number"]: entry for entry in engine.modes.values()}

    def predict(mode, saturation, hue, space, selector=2, bleach_toning=0, gain=256):
        entry, steps = entries[mode], rule["multipliers"]
        factor = gain * (steps[selector] if selector < len(steps) else rule["fallback_multiplier"]) // rule["divisor"]
        tone = bleach_toning if mode == 7 else hue
        return {"descriptor": entry["descriptor_index"], "indices": [saturation, hue, tone],
                "cc0": list(cc0(bank[entry["descriptor_index"], saturation, space == "adobergb"], factor)),
                "yc": list(yc(tables["hue_matrix_sets"][entry["hue_matrices"]][hue], tables["hue_right_matrix"])),
                "ycof": tables["toning"]["raw_14bit"][space][tone] if entry["toning"] else [0, 0]}

    return predict


def case(predict, row, **options):
    """Both colour spaces of one settings row (mode, saturation word, hue word, ...)."""
    both = {space: predict(*row[:3], space, **options) for space in SPACES}
    first = both[SPACES[0]]
    require(all(v["descriptor"] == first["descriptor"] and v["indices"] == first["indices"] for v in both.values()),
            "colour space changed a table or an index")
    return {"mode": row[0], "descriptor": first["descriptor"], "indices": first["indices"],
            **{space: {name: v[name] for name in ("cc0", "yc", "ycof")} for space, v in both.items()}}


def selected(internal):
    """Settings of the 256 counter bytes: a generated record or one of the five internal ones."""
    return [tuple(generated or internal[hex(offset)]) for offset, generated in map(choose, range(256))]


def summarize(presets, internal):
    """Expected parameters of the control, the presets and all 256 random inputs."""
    predict = model()
    selection = json.loads((DATA / "cross-selection.json").read_text(encoding="utf-8"))
    rows = selected(internal)
    require(selection["decoded_sha256"] == SOURCE and
            sha256(b"".join(map(bytes, rows))).hexdigest() == selection["settings_sha256"], "selection record")
    cases = [case(predict, row) for row in rows]
    hashes = selection["rgby_sha256_by_counter"]
    descriptors = Counter(c["descriptor"] for c in cases)
    return {
        "control": case(predict, (9, NEUTRAL[SATURATION], NEUTRAL[HUE])),
        "presets": [{"preset": n, "record": list(row), **case(predict, row)} for n, row in enumerate(presets, 1)],
        "internal_records": internal,
        "random": {
            "counters": len(cases), "settings_sha256": selection["settings_sha256"],
            "descriptor_counts": {str(d): descriptors[d] for d in sorted(descriptors)},
            "not_initial_descriptor": sum(c["descriptor"] != 0 for c in cases),
            "examples": {str(i): cases[i] for i in EXAMPLES},
            "distinct": {space: {
                "cc0": len({tuple(c[space]["cc0"]) for c in cases}),
                "rgby_cc0": len({(h, tuple(c[space]["cc0"])) for h, c in zip(hashes, cases)}),
                "rgby_cc0_yc_ycof": len({(h, json.dumps(c[space])) for h, c in zip(hashes, cases)}),
            } for space in SPACES},
            "outputs_sha256": sha256(json.dumps(cases, separators=(",", ":")).encode()).hexdigest(),
        },
    }


def replay(decoded):
    import unicorn
    import k3ii_tuning_emulator as fw

    arm = fw.arm
    image = fw.load_decoded(decoded)
    for site, target in CALLS.items():
        word, = struct.unpack_from("<I", image, site - fw.BASE)
        require(word >> 24 == 0xEB and site + 8 + 4 * (((word & 0xFFFFFF) ^ 0x800000) - 0x800000) == target,
                f"call at {site:#x}")
    e = fw.StillTuning(image)
    vm = e.vm
    reversal = e.factory_records()["reversal-film"]["raw"][1:3]  # saturation and hue of the factory record
    # Zero-filled object of the routine (it reads up to +0x1B385) and its third argument.
    this, aux = e.SCRATCH + 0x100000, e.SCRATCH + 0x120000
    trace, live = [], {"counter": 0, "clear_flags": False, "flags": None}

    def observe(uc, pc, size, data):
        if pc == 0x024D9194:  # counter service, replaced as in check_cross_selection
            uc.mem_write(uc.reg_read(arm.UC_ARM_REG_SP) + 0x18, struct.pack("<I", live["counter"]))
            uc.reg_write(arm.UC_ARM_REG_PC, 0x024D91A0)
            return
        trace.append((pc, *(uc.reg_read(r) for r in (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2))))
        if pc in SKIPPED:
            uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))
        elif pc == STILL:
            if live["clear_flags"]:
                uc.mem_write(this + FLAGS[0], bytes(FLAGS[1]))
            live["flags"] = bytes(uc.mem_read(this + FLAGS[0], FLAGS[1])).hex()

    # Hook before the harness first runs the matrix producers: translated code keeps no later hook.
    for pc in (0x024D9194, *ORDER, *SKIPPED):
        vm.hook_add(unicorn.UC_HOOK_CODE, observe, begin=pc, end=pc)
    e._call(CTOR, COORD)
    vm.mem_write(0x4040BA5C, bytes([1]))
    vm.mem_write(0x4040FAD4, bytes([1]))
    e.make(9)  # the settings block and context of a Cross Processing shot

    def record(offset):
        return e.read_mem(COORD + offset + 4, 6, "I") + e.read_mem(COORD + offset + 29, 3, "B")

    presets = [record(offset) for offset, *_ in PRESETS.values()]
    internal = {hex(offset): record(offset) for offset in INTERNAL}
    ram = [(begin, bytes(vm.mem_read(begin, end - begin + 1)))
           for begin, end, _ in vm.mem_regions() if begin != fw.BASE]

    def run(code, counter=0, space=SPACES[0], fields=None, gain_step=0, clear_flags=False):
        """One call of the parent, always from the same initial state."""
        for base, blob in ram:
            vm.mem_write(base, blob)
        trace.clear()
        live.update(counter=counter, clear_flags=clear_flags)
        for offset, word in {**NEUTRAL, CROSS: code, SPACE: SPACES.index(space), **(fields or {})}.items():
            vm.mem_write(e.RECIPE + offset, struct.pack("<I", word))
        vm.mem_write(aux + 0x430, struct.pack("<I", gain_step))
        e._call(PARENT, this, e.RECIPE, aux, e.CONTEXT)
        calls = [row for row in trace if row[0] in ORDER]
        settings = tuple(e.read_u32(e.RECIPE + field) for field in RECIPE_FIELDS)
        if tuple(row[0] for row in calls) == ORDER[:3]:
            return settings, None  # the matrix block was bypassed
        require(tuple(row[0] for row in calls) == ORDER, "call order")
        (_, obj, descriptor, saturation), (_, _, same, hue), (_, tone_obj, tone, mode_obj) = calls[4:]
        index, rest = divmod(descriptor - fw.DESC_BASE, fw.DESC_STRIDE)
        require(obj == this + 0x164 and same == descriptor and e.read_u32(mode_obj + 0x24) == descriptor
                and rest == 0, "one descriptor for CC0, YC and toning")
        words = e.read_mem(tone_obj + 0xC, 4, "h")
        require(words[2:] == [0, 0], "second toning pair")
        return settings, {"descriptor": index, "indices": [saturation, hue, tone],
                          "cc0": e.read_mem(obj + 0xC, 9, "h"), "yc": e.read_mem(obj + 0x24, 9, "h"),
                          "ycof": words[:2], "factor": e.read_mem(obj + 0x210, 2, "H"),
                          "skipped": [row[0] for row in trace if row[0] in SKIPPED]}

    predict = model()
    skipped, flags, checked = set(), set(), 0

    def check(code, counter, row, fields=None, gain_step=0, **options):
        nonlocal checked
        for space in SPACES:
            settings, seen = run(code, counter, space, fields, gain_step)
            require(settings[:3] == tuple(row[:3]) and (code == 0 or settings == tuple(row[:6])), "settings block")
            skipped.add(tuple(seen.pop("skipped")))
            flags.add(live["flags"])
            factor = seen.pop("factor")
            require(seen == predict(*row[:3], space, **options) and
                    factor == [options.get("gain", GAINS[0]), options.get("selector", NEUTRAL[SELECTOR])],
                    f"code {code}, counter {counter}, {space}")
            checked += 1

    check(0, 0, (9, NEUTRAL[SATURATION], NEUTRAL[HUE]))
    for number, row in enumerate(presets, 1):
        check(number + 1, 0, row)
    rows = selected(internal)
    for counter, row in enumerate(rows):
        check(1, counter, row)

    # Bleach Bypass reads its toning from another word, which the selection does not write.
    bleach = next(i for i, row in enumerate(rows) if row[0] == 7)
    muted = next(i for i, row in enumerate(rows) if row[0] == 5)
    for value in range(9):
        check(1, bleach, rows[bleach], {BLEACH_TONING: value}, bleach_toning=value)
        check(1, muted, rows[muted], {BLEACH_TONING: value})
    for value in range(6):
        check(1, muted, rows[muted], {SELECTOR: value}, selector=value)
    for step, gain in enumerate(GAINS):
        check(1, muted, rows[muted], {0x90: 0x00010001}, step, gain=gain)  # sets byte +0x92, keeps +0x90

    # With every change flag cleared the matrix block runs unless the selected mode is 0.
    natural = next(i for i, row in enumerate(rows) if row[0] == 0)
    require([run(1, i, clear_flags=True)[1] is None for i in (natural, muted)] == [True, False], "bypass control")
    require(len(skipped) == 1 and len(flags) == 1, "one path through the routine")
    return {
        "decoded_sha256": fw.DECODED_SHA256,
        "scope": "Parent routine with zero-filled object and third argument, harness settings block and "
                 "context, first call after static initialization. Listed producers return at once. "
                 "Parameters only: no hardware registers, pixels or JPEG.",
        "parent": hex(PARENT),
        "call_sites": {hex(site): hex(target) for site, target in CALLS.items()},
        "call_order": [hex(pc) for pc in ORDER],
        "returned_at_once": [hex(pc) for pc in skipped.pop()],
        "change_flags_at_still_routine": flags.pop(),
        "factor": {"gain": GAINS[0], "selector": NEUTRAL[SELECTOR]},
        "reversal_film_factory_saturation_hue": reversal,
        "parent_calls_checked": checked,
        "controls": {"bleach_bypass_toning_word": {"counter": bleach, "values": 9, "muted_counter": muted},
                     "factor_selector": {"counter": muted, "values": 6},
                     "gain_steps": {"counter": muted, "gains": list(GAINS)},
                     "flags_cleared": {"bypassed_counter": natural, "not_bypassed_counter": muted}},
        **summarize(presets, internal),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = replay(args.decoded)
    if args.compare:
        require(result == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(result, indent=2))
