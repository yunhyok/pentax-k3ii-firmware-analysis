"""Counterexamples for JPEG retry and StoreImage provenance.

SPDX-License-Identifier: GPL-2.0-only
"""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_jpeg_retry_store as audit


class RetryStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = [(ROOT / f).read_text(encoding="utf-8") for f in audit.FILES[3:]]
        cls.inputs = audit.audit(*cls.sources)

    def setUp(self):
        self.docs = [json.loads((ROOT / f).read_bytes()) for f in audit.FILES[:3]]
        self.alt, self.store, self.jpeg = self.docs
        self.bridge = self.store["jpeg_completion_bridge"]

    def report(self):
        return audit.compare(*self.docs, self.inputs)

    def test_public_snapshot(self):
        generated = (json.dumps(audit.analyze(), indent=2) + "\n").encode()
        self.assertEqual(generated, (ROOT / "analysis/jpeg-retry-store.json").read_bytes())

    def test_numeric_matches_do_not_join_probes(self):
        report = self.report()
        alt = report["alternate"]
        self.assertEqual(alt["counts_in_both_initial_and_retry_probes"], [1, 800, 801])
        self.assertEqual(alt["last_selector_count_return"][1:3], [(1, 801, 100), (2, 800, 100)])
        store = report["store_image"]
        self.assertEqual(store["boundary_output_offset"], "0x23c4")
        self.assertEqual(store["count_limit_matches_across_reset"], [[4096, 4096, "0x23dc"]])
        self.assertEqual(report["same_output_after_retry_to_request"], "unverified")

    def test_only_three_connected_outputs(self):
        outputs = self.report()["store_image"]["connected_after_capture_reset"]
        self.assertEqual([r["request_indices"] for r in outputs], [[0], [1], [0, 1]])
        self.assertTrue(all(0 < r["count"] <= r["capacity_input"] for r in outputs))
        self.assertEqual(self.report()["separate_jpeg"]["store_lengths"], [1193046, 493995])

    def test_reject_changed_call_or_reused_capture(self):
        for index, before, after in (
            (0, "job + 0x2600", "job + 0x23C4"),
            (0, "read(jpeg_output + 0xC)", "read(device + 0x28)"),
            (0, "result = run(0x576780", "result = run(0x576C80"),
            (1, "put(out_desc[0] + 8, limit)", "put(out_desc[1] + 8, limit)"),
            (1, "vm.mem_write(capture, bytes(0x16470))", "pass"),
            (1, "r6=0x03000002", "r6=event"),
            (2, "0x576C4C, 0x576C58", "0x576C4C, 0x576CA0"),
            (2, "# Execute the original module completion", "run(0x576C60) #"),
        ):
            sources = self.sources.copy()
            self.assertIn(before, sources[index])
            sources[index] = sources[index].replace(before, after)
            with self.subTest(change=after), self.assertRaises(ValueError):
                audit.audit(*sources)

    def test_reject_return_quality_substituted_for_count(self):
        case = self.alt["synthetic_a32"]["jpeg_retry_cases"][1]
        case["final_descriptor_count"] = case["returned_quality"]
        with self.assertRaisesRegex(ValueError, "final count"):
            self.report()

    def test_reject_missing_shared_target(self):
        self.jpeg["static"]["edges"]["jpeg_length_to_store"].remove([0x57676C, 0x78557C])
        with self.assertRaisesRegex(ValueError, "shared setter"):
            self.report()

    def test_reject_changed_boundary_and_request(self):
        control = self.bridge["count_boundary_cases"][-1]
        control["end_exclusive"] = 0x576CA0
        with self.assertRaisesRegex(ValueError, "isolated"):
            self.report()
        control["end_exclusive"] = 0x576C80
        connected = self.bridge["connected_cases"][0]
        connected["requests"][1]["length"] = 4097
        with self.assertRaisesRegex(ValueError, "indexed request"):
            self.report()
        connected["requests"][1]["length"] = 4096
        connected["codec_completions"][1]["native_callback_args"][1][-1] -= 1
        with self.assertRaisesRegex(ValueError, "callbacks"):
            self.report()

    def test_request_patterns_need_both_boundary_inputs(self):
        for cap in (2, 800, 4096, 2**32 - 3):
            model = audit.design(cap)
            self.assertEqual(model["positive_control_final_and_expected_request"], cap - 1)
            self.assertEqual(model["initial_count"], cap + 2)
            rows = set(model["possible_request_length_pairs"])
            self.assertEqual(len(rows), 6)
            self.assertEqual({x for x, _ in rows}, {None, cap})
            self.assertEqual({y for _, y in rows}, {None, cap, cap + 1})
        for invalid in (0, 1, 2**32 - 2):
            with self.assertRaisesRegex(ValueError, "capacity"):
                audit.design(invalid)


if __name__ == "__main__":
    unittest.main()
