"""Public AF observation and model checks. SPDX-License-Identifier: GPL-2.0-only"""

from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_af_request as model


def read(name):
    return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))


def subtract(x, a, d):
    # Direct bit complement, subtraction, truncation and signed halfword read.
    n = a - (x ^ 65535) if d else a + x
    raw = (n & 65535).to_bytes(2, "little")
    return max(0, int.from_bytes(raw, "little", signed=True))


class AFRequest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = model.analyze()

    def test_snapshot(self):
        self.assertEqual(self.report, read("af-request.json"))

    def test_reject_changed_evidence(self):
        inputs, control = read("af-input.json"), read("af-control.json")
        for file, section, label, key, wrong in (
            (0, "cases", "threshold_40", "native_additive", 0),
            (0, "cases", "alternate_state_2", "native_direction_flag_after_producer", 0),
            (0, "cases", "halfword_wrap", "native_request", 0),
            (1, "body_control_cases", "reverse_positive", "normalized_subtract_halfword", 101),
            (1, "body_control_cases", "low_ready", "band", 0),
            (1, "body_control_cases", "low_unready", "no_prepare_return", 1),
            (1, "body_control_cases", "calculation_flag_other", "computed_request", 230),
        ):
            docs = deepcopy((inputs, control))
            row, = (r for r in docs[file]["numeric"][section] if r["case"] == label)
            row[key] = wrong
            with self.subTest(case=label), self.assertRaisesRegex(ValueError, label):
                model.check_records(*docs)

    def test_alias_and_wrap(self):
        for x in range(65536):
            self.assertEqual(subtract(x, 50, 1), subtract(x, 51, 0))
            self.assertEqual(subtract(x, 65535, 1), model.request(x, 0, 0))
        self.assertEqual(subtract(65525, 50, 1), 40)
        self.assertEqual(subtract(65435, 331, 1), 231)

    def test_exact_observation_windows(self):
        # Explicit inclusive pre-clamp boundaries, independent of the sweep.
        for name, stop, lower, bands, upper in (
            ("same_additive", 0, [[230, 230]], [[365, 365], [400, 400]], [[32767, 32767]]),
            ("same_initial", 40, [[190, 230]], [[325, 400]], [[32727, 32767]]),
        ):
            result = self.report[name]
            tail = [[65536 - stop, 65535]] if stop else []
            self.assertEqual(result["request"]["ranges"], [[0, 32767]] + tail)
            self.assertEqual(result["ready_0"]["call"]["ranges"], lower + upper)
            self.assertEqual(result["ready_1"]["call"]["ranges"], [[0, 0]] + upper + tail)
            self.assertEqual(result["ready_0"]["call_and_band"]["ranges"], lower + bands + upper)
            self.assertEqual(result["ready_1"]["call_and_band"]["ranges"],
                             [[0, 0]] + lower + bands + upper + tail)

    def test_initial_domain(self):
        overlap = self.report["unknown_initial"]
        self.assertEqual(overlap["common_shift"], {"count": 65454, "ranges": [[42, 65495]]})
        self.assertEqual(overlap["common_normal_initial"]["ranges"], [[82, 65535]])
        self.assertEqual(overlap["common_alternate_initial"]["ranges"], [[41, 65494]])
        self.assertEqual(overlap["normal_only_shift"]["ranges"], [[1, 41]])
        self.assertEqual(overlap["alternate_only_shift"]["ranges"], [[0, 0], [65496, 65535]])

    def test_minimum_for_unknown_fixed_shift(self):
        probes = self.report["fixed_shift_recovery"]["next_counters"]
        self.assertEqual(len(probes), 3)
        # Two opposite inputs attain the lower bound, but still have the same
        # (0, 0) reply for two shifts. The proposed three always recover a shift.
        self.assertEqual([s for s in range(65536) if not any(subtract(x, s, 0)
                          for x in (0, 32768))], [0, 32768])
        for s in range(65536):
            inferred = {(q - x) % 65536 for x in probes if (q := subtract(x, s, 0))}
            self.assertEqual(inferred, {s})
