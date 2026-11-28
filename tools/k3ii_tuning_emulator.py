"""Run PENTAX K-3 II (firmware 1.12) Custom Image tuning routines in Unicorn.

SPDX-License-Identifier: GPL-2.0-only
Runs original ARM instructions from a user-supplied decoded firmware image
(`decoded.bin`) to read CC0, YC, gamma curves, expanded NEON gamma tables,
and factory Custom Image descriptors. Nothing from the firmware binary is
embedded in this file.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn import arm_const as arm

DECODED_SIZE = 16_838_656
DECODED_SHA256 = "1b87bf35b290e4b4e8910beb4055c34f97504b65e249ad65e5ccc0402bd14cfc"
BASE = 0x02000000

# Initialized .data copy and static constructors in firmware 1.12.
STARTUP_COPY = (0x02000288, 0x020002A0)
DATA_LMA = 0xA84504
DATA_VMA = 0x404094B0
DATA_SIZE = 0x15EB0
AEABI_ATEXIT = 0x0271248C
STATIC_CTORS = (0x02979714, 0x02979864, 0x0297AA9C, 0x0297BCC0, 0x024DE1F4)

# Custom Image profile table & descriptor table initialized by static constructors.
INIT_PROFILE_TABLE = 0x024DBC14
FILL_PROFILES = 0x024DABD8
GET_CONTROL_C = 0x024DB1CC
GET_CONTROL_84 = 0x024DB1EC
GET_SELECTOR = 0x024DB21C
GET_SPLIT = 0x024DB23C
DESC_BASE = 0x404828E4
DESC_STRIDE = 0xDC

# Colour matrix and tone producers.
CALC_CC0 = 0x024C2598
CALC_YC = 0x024C255C
CALC_TONE = 0x024DDAB8
EXPAND_TONE = 0x024DC910

MODES = {
    "natural": 0,
    "bright": 1,
    "portrait": 2,
    "landscape": 3,
    "vibrant": 4,
    "muted": 5,
    "reversal-film": 6,
    "bleach-bypass": 7,
    "radiant": 8,
    "cross-processing": 9,
    "monochrome": 10,
}

# Mapping from profile index (0..10) to the 11 matrix descriptors at DESC_BASE.
PROFILE_TO_DESC = {
    0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 8, 6: 9, 7: 10, 8: 5, 9: 0, 10: 6,
}

SLIDERS = ("saturation", "hue", "key", "contrast", "highlight", "shadow")


def load_decoded(path: Path) -> bytes:
    """Read and SHA-256-verify the decoded K-3 II firmware 1.12 image."""
    data = Path(path).read_bytes()
    if len(data) != DECODED_SIZE or hashlib.sha256(data).hexdigest() != DECODED_SHA256:
        raise ValueError("decoded firmware identity mismatch: expected K-3 II v1.12 decoded.bin")
    return data


def read_rom(data: bytes, address: int, count: int, fmt: str) -> list[int]:
    """Read `count` values of struct format `fmt` from a virtual ROM address."""
    return list(struct.unpack_from(f"<{count}{fmt}", data, address - BASE))


@dataclass
class TuningOutput:
    """Hardware-facing Custom Image tuning outputs read from emulator RAM."""

    cc0: list[int]
    yc: list[int]
    gamma: list[int]
    gamma_expanded: list[int]


class StillTuning:
    """Reusable Cortex-A9 Unicorn harness initialized with K-3 II constructors."""

    SCRATCH = 0x10000000
    STOP = 0x103FF000
    SP = 0x103FE000
    CC_OBJ = 0x10020000
    TONE_OBJ = 0x10040000
    RECIPE = 0x10070000
    CONTEXT = 0x10080000
    PACKED = 0x10090000
    PROFILES = 0x100A0000

    def __init__(self, data: bytes):
        self.data = data
        vm = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A9)
        for base, size in ((BASE, 0x01000000), (0x10000000, 0x00400000),
                           (0x20000000, 0x00100000), (0x40300000, 0x00300000)):
            vm.mem_map(base, size)
        vm.mem_write(BASE, data[:0x01000000])
        # Stub __aeabi_atexit (BX LR) in emulator RAM so C++ static constructors complete cleanly.
        vm.mem_write(AEABI_ATEXIT, struct.pack("<I", 0xE12FFF1E))
        vm.mem_write(self.STOP, struct.pack("<I", 0xE1A00000))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
        vm.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xF00000)
        vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
        self.vm = vm

        self._call(STARTUP_COPY[0], until=STARTUP_COPY[1])
        for ctor in STATIC_CTORS:
            self._call(ctor)
        self._call(INIT_PROFILE_TABLE)
        self._call(FILL_PROFILES, self.PROFILES)

    def _call(self, entry: int, *args: int, until: int | None = None, count: int = 400_000) -> int:
        vm = self.vm
        stop = self.STOP if until is None else until
        vm.reg_write(arm.UC_ARM_REG_SP, self.SP)
        vm.reg_write(arm.UC_ARM_REG_LR, stop)
        for index, value in enumerate(args[:4]):
            vm.reg_write(getattr(arm, f"UC_ARM_REG_R{index}"), value & 0xFFFFFFFF)
        vm.emu_start(entry, stop, count=count)
        if vm.reg_read(arm.UC_ARM_REG_PC) != stop:
            raise RuntimeError(f"emulator did not stop at {stop:#x} (pc={vm.reg_read(arm.UC_ARM_REG_PC):#x})")
        return vm.reg_read(arm.UC_ARM_REG_R0)

    def read_u32(self, address: int) -> int:
        return struct.unpack("<I", self.vm.mem_read(address, 4))[0]

    def read_mem(self, address: int, count: int, fmt: str) -> list[int]:
        size = struct.calcsize(f"<{count}{fmt}")
        return list(struct.unpack(f"<{count}{fmt}", self.vm.mem_read(address, size)))

    def descriptor_pointers(self, desc_index: int) -> dict[str, int]:
        """Read initialized pointer fields from Desc[desc_index]."""
        words = self.read_mem(DESC_BASE + desc_index * DESC_STRIDE, 8, "I")
        return {"common": words[1], "mode": words[2], "sat_set": words[3], "hue_set": words[7]}

    def factory_records(self) -> dict[str, dict]:
        """Read the 12-byte factory setting record and getter outputs for each Custom Image."""
        records = {}
        for mode, number in MODES.items():
            selector = self._call(GET_SELECTOR, self.PROFILES, number)
            control_c = self._call(GET_CONTROL_C, self.PROFILES, number)
            control_84 = self._call(GET_CONTROL_84, self.PROFILES, number)
            split = self._call(GET_SPLIT, self.PROFILES, number)
            node = self.read_u32(self.PROFILES + 4 * number)
            raw_addr = self.read_u32(node + 4)
            raw = list(self.vm.mem_read(raw_addr, 12))
            has_toning = mode in ("muted", "bleach-bypass")
            records[mode] = {
                "profile": number,
                "selector": selector,
                "raw": raw,
                "control_c": control_c,
                "control_84": control_84,
                "split_parameter": split,
                "saturation": 0 if mode == "monochrome" else raw[1] - 4,
                "hue": 0 if (has_toning or mode == "monochrome") else raw[2] - 4,
                "toning": raw[2] if has_toning else None,
                "sharpness": raw[3] - 4,
                "key": raw[4] - 4,
                "contrast": raw[5] - 4,
                "highlight": raw[6] - 4,
                "shadow": raw[7] - 4,
                "sharpness_kind": raw[8],
            }
        return records

    def make(
        self,
        profile: int,
        saturation: int = 0,
        hue: int = 0,
        key: int = 0,
        contrast: int = 0,
        highlight: int = 0,
        shadow: int = 0,
        adobe_rgb: bool = False,
        highlight_correction: bool = False,
        exposure_gain: int = 0x2000,
    ) -> TuningOutput:
        """Execute original ARM matrix and tone producers for one setting combination."""
        vm = self.vm
        desc_addr = DESC_BASE + PROFILE_TO_DESC[profile] * DESC_STRIDE

        # Effective menu sliders per mode: Reversal locks all; Muted/Bleach fix hue; Mono fixes sat & hue.
        eff_sat = 0 if profile in (6, 10) else saturation
        eff_hue = 0 if profile in (5, 6, 7, 10) else hue
        eff_key = 0 if profile == 6 else key
        eff_con = 0 if profile == 6 else contrast
        eff_hi = 0 if profile == 6 else highlight
        eff_sh = 0 if profile == 6 else shadow

        vm.mem_write(self.CC_OBJ, b"\0" * 0x240)
        vm.mem_write(self.CC_OBJ + 0x1FC, bytes([1 if adobe_rgb else 0]))
        vm.mem_write(self.CC_OBJ + 0x210, struct.pack("<2H", 256, 2))
        sat_index = 0 if profile == 10 else (eff_sat + 4)
        self._call(CALC_CC0, self.CC_OBJ, desc_addr, sat_index)
        cc0 = self.read_mem(self.CC_OBJ + 0xC, 9, "h")

        self._call(CALC_YC, self.CC_OBJ, desc_addr, eff_hue + 4)
        yc = self.read_mem(self.CC_OBJ + 0x24, 9, "h")

        vm.mem_write(self.TONE_OBJ + 0x18A18, struct.pack("<I", self.RECIPE))
        vm.mem_write(self.TONE_OBJ + 0x18A0C, struct.pack("<I", self.CONTEXT))
        vm.mem_write(self.TONE_OBJ + 0x18A58, struct.pack("<I", 0xFFFFFFFF))
        vm.mem_write(self.RECIPE + 0x44, struct.pack("<I", profile))
        vm.mem_write(self.RECIPE + 0x0C, struct.pack("<I", 4 + eff_con))
        vm.mem_write(self.RECIPE + 0x84, struct.pack("<I", 4 + eff_key))
        vm.mem_write(self.RECIPE + 0x88, struct.pack("<I", 4 + eff_hi))
        vm.mem_write(self.RECIPE + 0x8C, struct.pack("<I", 4 + eff_sh))
        vm.mem_write(self.RECIPE + 0x90, bytes([1]))
        vm.mem_write(self.RECIPE + 0x73, bytes([1 if highlight_correction else 0]))
        vm.mem_write(self.CONTEXT + 0x7A74, struct.pack("<I", exposure_gain))

        self._call(CALC_TONE, self.TONE_OBJ)
        gamma = self.read_mem(self.TONE_OBJ + 8, 256, "H")
        self._call(EXPAND_TONE, 0, self.TONE_OBJ + 8, self.PACKED)
        expanded = self.read_mem(self.PACKED, 1280, "H")
        return TuningOutput(cc0=cc0, yc=yc, gamma=gamma, gamma_expanded=expanded)
