"""Replay K-3 II 1.12 Cross Processing selection with a synthetic counter.

SPDX-License-Identifier: GPL-2.0-only
The counter service is replaced. The selector, PRNG, Box–Muller transform,
settings conversion and RGBY split execute in the supplied image.
"""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import permutations
import json
import math
from pathlib import Path
import struct

from check_cross_processing import (COORD, CTOR, PRESETS, SELECT, SPLIT,
                                    TABLE_PTRS, require, split_gamma)


OUTER = 0x024BB544
CONTEXT_RECORD = 0x7A7C
ORDER = tuple(permutations(range(3)))
DIVISORS = (8, 9, 10, 11, 12)
RECIPE_FIELDS = (0x44, 0x10, 0x14, 0x84, 0x0C, 0x08)


def draws(counter):
    """Initial 24 additive-generator outputs, enough for this finite sweep."""
    state = []
    x = (counter & 255) * 100
    for _ in range(55):
        state.append((x + (x >> 16)) & 0xFFFFFFFF)
        x = (69069 * x + 0x66D619E1) & 0xFFFFFFFF
    state.reverse()
    return ((a + b) & 0x7FFFFFFF for a, b in zip(state, state[31:]))


def choose(counter):
    """Predict either a constructed record or one of five fixed offsets."""
    stream = draws(counter)

    def sample(trig, modulus):
        n = next(stream)
        while n == 0:
            n = next(stream)
        radius = math.sqrt(-2 * math.log(n / 2147483647))
        angle = (next(stream) / 2147483647) * 6.2831853076
        return abs(int(1000 * (radius * trig(angle)))) % modulus

    rgb = ORDER[sample(math.cos, 6)]
    bucket = int(next(stream) / 21474836.47)
    for i, divisor in enumerate(DIVISORS):
        if bucket % divisor == 0:
            return 0x2C + 32 * i, None
    fields = (sample(math.sin, 10), sample(math.sin, 8), sample(math.sin, 9),
              4 + sample(math.cos, 5), sample(math.sin, 9), sample(math.sin, 5))
    return 0x0C, fields + rgb


def replay(decoded, *, observe_curves=None):
    import unicorn
    import k3ii_tuning_emulator as fw

    e = fw.StillTuning(fw.load_decoded(decoded))
    vm = e.vm
    e._call(CTOR, COORD)
    vm.mem_write(0x4040BA5C, bytes([1]))
    vm.mem_write(0x4040FAD4, bytes([1]))
    tables = [e.read_mem(p, 256, "H") for p in e.read_mem(TABLE_PTRS, 3, "I")]

    def read_record(offset):
        address = COORD + offset
        return tuple(e.read_mem(address + 4, 6, "I") + e.read_mem(address + 29, 3, "B"))

    fixed = {off: read_record(off) for off in range(0x2C, 0xAD, 32)}
    entries, seeds = [], []
    counter = 0

    def observe(uc, pc, size, data):
        if pc == SELECT:
            entries.append(uc.reg_read(fw.arm.UC_ARM_REG_R1))
        elif pc == 0x024D9194:
            sp = uc.reg_read(fw.arm.UC_ARM_REG_SP)
            uc.mem_write(sp + 0x18, struct.pack("<I", counter))
            uc.reg_write(fw.arm.UC_ARM_REG_PC, 0x024D91A0)
        else:
            seeds.append(uc.reg_read(fw.arm.UC_ARM_REG_R0))

    for pc in (SELECT, 0x024D9194, 0x024D91B0):
        vm.hook_add(unicorn.UC_HOOK_CODE, observe, begin=pc, end=pc)

    def select(code, value, saved=None):
        nonlocal counter
        counter = value
        entries.clear()
        seeds.clear()
        vm.mem_write(e.CONTEXT + CONTEXT_RECORD, saved or bytes(28))
        vm.mem_write(e.RECIPE + 0xC0, struct.pack("<I", code))
        vm.mem_write(e.RECIPE + 0x44, struct.pack("<I", 9))
        e._call(OUTER, e.SCRATCH, e.RECIPE, e.SCRATCH + 0x1000, e.CONTEXT)
        require(entries == ([code - 1] if code else []), f"outer selector {code}")
        require(seeds == ([(value & 255) * 100] if code else []), "seed")
        if not code:
            return
        off = e.read_u32(COORD + 0x14C) - COORD
        row = read_record(off)
        require(tuple(e.read_u32(e.RECIPE + f) for f in RECIPE_FIELDS) == row[:6], "recipe")
        return off, row

    e.make(9)
    select(0, 0)
    for preset, (offset, ids, key, contrast) in PRESETS.items():
        off, row = select(preset + 1, 0)
        require((off, row[6:], row[3] - 4, row[4] - 4) ==
                (offset, ids, key, contrast), "preset mapping")

    counts, orders = Counter(), Counter()
    settings, curves = sha256(), sha256()
    modes = Counter()
    unique = set()
    samples = []
    fingerprints = []
    for value in range(256):
        off, row = select(1, value)
        expected_off, generated = choose(value)
        require(off == expected_off and row == (generated or fixed[expected_off]),
                f"selection at counter {value}")
        counts[hex(off)] += 1
        if generated:
            orders["".join(map(str, row[6:]))] += 1
        unique.add(row)
        samples.append((off, row, bytes(vm.mem_read(e.CONTEXT + CONTEXT_RECORD, 28))))
        # Use the actual common curve as input. Check all four outputs independently.
        vm.mem_write(e.TONE_OBJ + 0x18A58, bytes([255]) * 4)
        e._call(fw.CALC_TONE, e.TONE_OBJ)
        common = e.read_mem(e.TONE_OBJ + 8, 256, "H")
        expected = split_gamma(common, [tables[j] for j in row[6:]])
        e._call(SPLIT, e.TONE_OBJ)
        actual = e.read_mem(e.TONE_OBJ + 0x1820C, 1024, "H")
        require(actual == sum(expected, []), f"RGBY at counter {value}")
        if observe_curves is not None:
            observe_curves(row, common, actual)
        settings.update(bytes(row))
        packed = struct.pack("<1024H", *actual)
        curves.update(packed)
        fingerprints.append(sha256(packed).hexdigest())
        modes[str(row[0])] += 1

    require(len(counts) == 6 and len(orders) == 6, "branch coverage")
    for value, (off, row, _) in enumerate(samples):
        require(select(1, 0xA5B6C700 | value) == (off, row), "upper-byte control")
    restored = 0
    for code in range(5, 9):
        for _, row, saved in samples:
            vm.mem_write(COORD + 0x0C + 4, bytes(28))
            require(select(code, 0x1234ABCD, saved) == (0x0C, row), "context restore")
            restored += 1
    return {
        "decoded_sha256": fw.DECODED_SHA256,
        "outer": hex(OUTER), "selector": hex(SELECT), "recipe_offset": "0xc0",
        "dispatch_by_input_0_to_8": [None, *range(8)],
        "counter_bytes": len(samples), "upper_byte_controls": len(samples),
        "record_counts": dict(sorted(counts.items())),
        "generated_rgb_orders": dict(sorted(orders.items())), "distinct_settings": len(unique),
        "rgby_values_checked": sum(counts.values()) * 1024,
        "mode_counts": dict(sorted(modes.items())),
        "distinct_rgby": len(set(fingerprints)),
        "rgby_sha256_by_counter": fingerprints,
        "settings_sha256": settings.hexdigest(), "rgby_sha256": curves.hexdigest(),
        "context_offset": hex(CONTEXT_RECORD), "context_round_trips": restored,
        "scope": "Synthetic service result and zeroed auxiliary state. Counts over 256 low bytes, "
                 "not shooting probabilities. Common curve from ARM. No UI, persistent storage, ISP or JPEG.",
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
