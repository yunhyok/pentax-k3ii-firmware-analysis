"""Independent byte-level checks on the public AF model. SPDX-License-Identifier: GPL-2.0-only"""

from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_af_response as model


def read(name):
    return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))


def signed_request(data):
    return max(0, int.from_bytes(data, "big", signed=True))


class AFResponse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = model.analyze()

    def test_snapshot(self):
        self.assertEqual(self.report, read("af-response.json"))

    def test_evidence_changes(self):
        originals = read("af-control.json"), read("af-drive.json")
        for file, key, value in (
            (0, ("decoded_sha256",), "wrong"),
            (1, ("capability", "lens_object_offset"), 4),
            (0, ("control", "lens_calculation_query", "response_word_order"), "little-endian"),
            (1, ("branch_checks", 0, "target_va"), 0),
            (0, ("numeric", "acquisition_cases", 2, "transactions"), [[0x8205, 1]]),
            (0, ("numeric", "acquisition_cases", 6, "end_va"), 0x2094E0C),
            (1, ("numeric", "drive_cases", 5, "stored_capability"), 0),
            (1, ("numeric", "drive_cases", 1, "outbound_payloads"), [[0], [69, 3]]),
            (0, ("numeric", "lens_control_cases", 0, "previous_response_word"), 0x4001),
            (0, ("numeric", "lens_control_cases", 1, "pulse_remaining_halfword"), 1023),
            (0, ("numeric", "lens_control_cases", 2, "reply"), 0x0201),
            (0, ("numeric", "lens_control_cases", 2, "computed_request"), 0),
        ):
            docs = deepcopy(originals)
            target = docs[file]
            for item in key[:-1]:
                target = target[item]
            target[key[-1]] = value
            with self.subTest(path=key), self.assertRaises(ValueError):
                model.check_records(*docs)

    def test_cache_and_error_are_different_events(self):
        for b in range(256):
            self.assertEqual(model.acquire(0x80, b, None, None), (b, None, []))
            if b:
                self.assertEqual(model.acquire(0x40, b, None, None), (b, 0x2094E78, []))
            self.assertEqual(model.acquire(0x40, 0, b, 7), (0, 0x2094E70, [[0x8205, 1]]))
            stored, end, tx = model.acquire(0x40, 0, b, 0)
            self.assertEqual((stored, tx), (b, [[0x8205, 1]]))
            self.assertEqual(end, 0x2094E0C if b % 2 else 0x2094E70)
            self.assertEqual(model.predicate(stored), (b // 64) % 2)
        counts = self.report["capability_0x8205"]["distinguishable_by"]
        self.assertEqual(counts, {"predicate": 128, "predicate_and_end": 192, "cache": 255})

    def test_carry_from_capability(self):
        data = self.report["request_0x8211"]["no_write"]
        requests = [signed_request(bytes([hi, lo])) for hi in range(256)
                    if hi & 0x40 for lo in range(256)]
        self.assertEqual(set(requests), {0} | set(range(16384, 32768)))
        self.assertNotIn(513, requests)
        self.assertEqual(data["fresh_lens_capability"],
                         {"words": len(requests), "zero_requests": requests.count(0),
                          "distinct_requests": len(set(requests)),
                          "inclusive_request_ranges": [[0, 0], [16384, 32767]]})
        self.assertEqual(data["fresh_0x40"]["inclusive_request_ranges"], [[16384, 16639]])
        self.assertEqual(data["fresh_0xc0"]["zero_requests"], 256)
        self.assertEqual(data["unknown_prior_word"]["inclusive_request_ranges"], [[0, 32767]])

    def test_partial_updates_and_zero_collisions(self):
        rows = self.report["request_0x8211"]["word_comparisons"]
        self.assertEqual([r["prior_word"] for r in rows], [513, 0, 65535])
        self.assertEqual([r["full_and_no_write_same_request"] for r in rows], [1, 32769, 32769])
        self.assertEqual([r["four_distinct_requests"] for r in rows], [127 * 255, 127 * 255, 0])
        self.assertEqual(model.updates(513, 258), {"neither": 513, "high_only": 257,
                                                   "low_only": 514, "both": 258})
        self.assertEqual(model.updates(0xFFFF, 0x8000)["both"], model.request(0))
        self.assertEqual(model.updates(0x0201, 0x0201)["both"], model.request(513))
        for i in range(65536):
            new = i.to_bytes(2, "big")
            expected = {"neither": 513, "high_only": signed_request(new[:1] + bytes([1])),
                        "low_only": signed_request(bytes([2]) + new[1:]),
                        "both": signed_request(new)}
            self.assertEqual(model.updates(513, i), expected)
