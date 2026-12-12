"""Check K-3 II 1.12 preset selection, common gamma, RGBY and NEON expansion.

SPDX-License-Identifier: GPL-2.0-only
Only the offline ARM harness reads firmware. Synthetic inputs are described in
analysis/firmware-color-pipeline.html#cross-processing.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from k3ii_color_engine import Engine


COORD = 0x40481AE0
CTOR, SET_ACTIVE, SELECT = 0x024D897C, 0x024E2414, 0x024D9184
SPLIT, PACK = 0x024DD6D4, 0x024DD42C
TABLE_PTRS = 0x4040BA60
# offset in coordinator, RGB selectors, menu key, menu contrast
PRESETS = {1: (0xEC, (0, 1, 2), 2, -4), 2: (0x10C, (2, 1, 0), 4, -3),
           3: (0x12C, (2, 0, 1), 1, -1)}
K3III_RTOS_HASH = "342d2f35405e8daf1797dfe431d2e4aa70f4b52a2c242a29df48206672f1dfb4"
K3III_TABLES = (0x53C1578C, 0x53C15B8C, 0x53C15FA4)


def lookup(table, x):
    j, t = divmod(x, 64)
    if j >= 255:
        return table[255]
    d = (table[j + 1] - table[j]) * t
    return table[j] + (d // 64 if d >= 0 else -((-d) // 64))


def split_gamma(common, tables):
    rgb = [[lookup(table, x) for x in common] for table in tables]
    return rgb + [[(77*r + 150*g + 29*b) >> 8 for r, g, b in zip(*rgb)]]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def cross_check(other, raw_tables):
    with other.open("rb") as f:
        f.seek(0x1C19C)
        rtos = f.read(25483200)
    require(sha256(rtos).hexdigest() == K3III_RTOS_HASH, "expected K-3 III 2.20 RTOS")
    for address, raw in zip(K3III_TABLES, raw_tables, strict=True):
        off = address - 0x52500000
        require(rtos[off:off+512] == raw, "different K-3 III table")


def replay(decoded, other=None):
    import unicorn
    import k3ii_tuning_emulator as fw

    image = fw.load_decoded(decoded)
    model = Engine.load()
    rows = []
    digest = sha256()
    for preset in PRESETS:
        e = fw.StillTuning(image)
        vm = e.vm
        obj = e.TONE_OBJ
        e._call(CTOR, COORD)
        # Already constructed coordinator. Use zero-filled auxiliary state:
        # +0x63d off selects direct expansion of the RGBY curves.
        vm.mem_write(0x4040BA5C, bytes([1]))
        vm.mem_write(0x4040FAD4, bytes([1]))
        e._call(SET_ACTIVE, COORD, 1)
        skipped = []

        def skip_seed(uc, address, size, data):
            skipped.append(address)
            uc.reg_write(fw.arm.UC_ARM_REG_PC, 0x024D91B4)

        vm.hook_add(unicorn.UC_HOOK_CODE, skip_seed, begin=0x024D9194, end=0x024D9194)
        e.make(9)  # populate the baseline recipe and context
        vm.mem_write(e.RECIPE + 0xC0, struct.pack("<I", preset))
        e._call(SELECT, COORD, preset, e.RECIPE, e.CONTEXT)
        require(skipped == [0x024D9194], "seed block")
        rec = e.read_u32(COORD + 0x14C)
        ids = tuple(e.read_mem(rec + 0x1D, 3, "B"))
        mode = e.read_u32(e.RECIPE + 0x44)
        key = e.read_u32(e.RECIPE + 0x84) - 4
        contrast = e.read_u32(e.RECIPE + 0x0C) - 4
        require(mode == 5 and (rec - COORD, ids, key, contrast) == PRESETS[preset], "preset")
        pointers = e.read_mem(TABLE_PTRS, 3, "I")
        raw = [bytes(vm.mem_read(p, 512)) for p in pointers]
        tables = [struct.unpack("<256H", blob) for blob in raw]
        vm.mem_write(obj + 0x18A58, bytes([255]) * 4)  # invalidate common curve cache
        e._call(fw.CALC_TONE, obj)
        common = model.gamma("muted", key=key, contrast=contrast)
        require(e.read_mem(obj + 8, 256, "H") == common, "common curve")
        main = split_gamma(common, [tables[j] for j in ids])
        rows.append({"preset": preset, "record_offset": hex(rec - COORD), "mode": mode,
                     "key": key, "contrast": contrast, "rgb_indices": list(ids),
                     "common_at_32": common[32], "rgby_at_32": [v[32] for v in main]})
        # Keep the same common curve. Exercise the enable and bypass paths in turn.
        for gate, expected in ((preset, main), (0, [common] * 4)):
            vm.mem_write(e.RECIPE + 0xC0, struct.pack("<I", gate))
            e._call(SPLIT, obj)
            e._call(PACK, obj)
            for channel, curve in enumerate(expected):
                actual = e.read_mem(obj + 0x1820C + 512 * channel, 256, "H")
                packed = e.read_mem(obj + 0x1420C + 0x1000 * channel, 1280, "H")
                require(actual == curve, f"split {preset}/{gate}/{channel}")
                require(packed == model.expand_gamma(curve), f"NEON {preset}/{gate}/{channel}")
                digest.update(struct.pack("<1536H", *actual, *packed))
    evidence = {"decoded_sha256": fw.DECODED_SHA256, "presets": rows,
                "table_addresses": [hex(p) for p in pointers],
                "table_sha256": [sha256(blob).hexdigest() for blob in raw],
                "common_values_checked": len(rows) * 256, "bypass_controls": len(rows),
                "rgby_values_checked": len(rows) * 2 * 4 * 256,
                "expanded_values_checked": len(rows) * 2 * 4 * 1280,
                "rgby_and_expanded_sha256": digest.hexdigest(),
                "scope": "Preset dispatch with seed block skipped and synthetic singleton state. No UI, random mode, ISP or JPEG."}
    if other:
        cross_check(other, raw)
        evidence["k3iii"] = {"rtos_sha256": K3III_RTOS_HASH, "tables": [hex(a) for a in K3III_TABLES],
                             "identical_bytes": sum(map(len, raw))}
    return evidence


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("decoded", type=Path)
    parser.add_argument("--k3iii-decoded", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = replay(args.decoded, args.k3iii_decoded)
    if args.compare:
        published = json.loads(args.compare.read_text(encoding="utf-8"))
        if not args.k3iii_decoded:
            published.pop("k3iii", None)
        require(result == published, "results differ from record")
    print(json.dumps(result, indent=2))
