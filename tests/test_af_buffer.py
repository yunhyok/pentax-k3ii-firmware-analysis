"""Independent checks on the K-3 II AF buffer comparison. SPDX-License-Identifier: GPL-2.0-only"""

from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_af_buffer as model


def read(name):
    return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))


def signed(high, low):
    return max(0, int.from_bytes(bytes((high, low)), "big", signed=True))


class AFBuffer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = model.analyze()

    def test_snapshot(self):
        self.assertEqual(self.report, read("af-buffer.json"))

    def test_setup_changes(self):
        drive, control = ((ROOT / name).read_text(encoding="utf-8") for name in
                          ("verify_af_drive.py", "verify_af_control.py"))
        with self.assertRaises(ValueError):
            model.compare_layouts(model.layout(model.fixture(drive)),
                                  model.layout(model.fixture(control.replace(
                                      "0x18: pulse", "0x18: position"))))
        for source, old, new in ((drive, "r1=5", "r1=8"),
                                 (drive, "0x4E0F8", "0x52E98"),
                                 (drive, "sdm + 4", "sdm + 5"),
                                 (control, "sdm + 4", "sdm + 6")):
            altered = model.fixture(source.replace(old, new))
            with self.subTest(change=(old, new)), self.assertRaises(ValueError):
                model.check_calls(altered if source == drive else model.fixture(drive),
                                  altered if source == control else model.fixture(control))

    def test_observations(self):
        docs = read("af-drive.json"), read("af-control.json")
        dispatch = next(i for i, r in enumerate(docs[1]["branch_checks"])
                        if r["file_offset"] == 0x94E14)
        for doc, path, value in (
            (0, ("numeric", "drive_cases", 2, "outbound_payloads"), [[0, 0], [3, 69]]),
            (0, ("numeric", "drive_cases", 5, "lens_transactions"), [[0x8900, 2]]),
            (0, ("numeric", "stubbed_file_offsets"), [0x93F94]),
            (1, ("branch_checks", dispatch, "target_va"), 0x02093D24),
            (1, ("numeric", "acquisition_cases", 5, "end_va"), 0x02094E18),
            (1, ("numeric", "acquisition_cases", 5, "transactions"), [[0x8205, 1], [0x8211, 2]]),
            (1, ("numeric", "lens_control_cases", 0, "prepare_argument"), 5),
            (1, ("numeric", "lens_control_cases", 2, "continuation_va"), 0x0204E0F8),
        ):
            changed = deepcopy(docs)
            item = changed[doc]
            for key in path[:-1]:
                item = item[key]
            item[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                model.check_records(*changed)

    def test_marker_design(self):
        result = self.report["source_model"]
        tags = {k: int(v, 16) for k, v in result["hypothetical_split_markers"].items()}
        self.assertEqual(set(model.predictions(dict.fromkeys(tags, 837)).values()), {837})
        outcomes = model.predictions(tags)
        self.assertEqual(set(outcomes.values()), {256 * a + 17 * b
                                                for a in range(1, 6) for b in range(1, 6)})
        self.assertEqual(len(outcomes), 25)
        self.assertEqual(outcomes["motor+0x18", "comm+0x24"], 0x0255)
        self.assertNotIn(837, outcomes.values())
        tags["motor+0x14"] = tags["motor+0x18"]
        self.assertEqual(len(set(model.predictions(tags).values())), 16)

    def test_requests_by_byte_change(self):
        result = self.report["reuse_model"]
        self.assertEqual({signed(0, i) for i in range(256)}, set(range(256)))
        high = {signed(i, 69) for i in range(256)}
        low = {signed(3, j) for j in range(256)}
        self.assertEqual(high, {0} | set(range(69, 32768, 256)))
        self.assertEqual(low, set(range(768, 1024)))
        self.assertEqual(high & low, {837})
        self.assertEqual(signed(128, 69), 0)
        self.assertEqual(result["0x8900_distinct_requests_allowing_changes"],
                         {"high_byte_only": len(high), "low_byte_only": len(low),
                          "at_most_one_byte": len(high | low), "unrestricted": 32768})
        self.assertEqual(result["0x8900_requests_by_minimum_changed_positions"],
                         {"0": 1, "1": 383, "2": 32384})
        self.assertEqual(result["0x8900_minimum_for_control_requests"], {"258": 2, "0": 1, "513": 2})
        self.assertFalse({258, 513} & (high | low))
        for word in range(65536):
            self.assertEqual(model.request(word), signed(*divmod(word, 256)))
