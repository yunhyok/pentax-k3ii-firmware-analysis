"""Independent checks on K-3 II JPEG length attribution. SPDX-License-Identifier: GPL-2.0-only"""

from copy import deepcopy
from itertools import product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_buffer_origin as model


def read(name):
    return json.loads((ROOT / "analysis" / f"{name}.json").read_text(encoding="utf-8"))


class BufferOrigin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = model.analyze()
        cls.jpeg = read("jpeg-buffers")
        cls.store = read("store-image-records")
        cls.bridge = cls.store["jpeg_completion_bridge"]

    def test_snapshot_and_fixture(self):
        self.assertEqual(self.report, read("buffer-origin"))
        setup = (ROOT / "verify_store_image_records.py").read_text(encoding="utf-8")
        self.assertEqual(model.bridge_setup(setup), (0x10040000, 0x11000003, [8192, 4096]))
        for old, new in (("0x2E8, 0x1000", "0x2EC, 0x1000"),
                         ("int(split)", "1"), ("r5=index", "r5=0")):
            with self.subTest(change=old), self.assertRaises(ValueError):
                model.bridge_setup(setup.replace(old, new))

    def test_compatible_offsets_do_not_link_independent_runs(self):
        prep = read("capture-prepare")
        hist = read("buffer-history")["synthetic_a32"]
        cap = 0x10040000
        records = [int(r, 16) for r in self.report["layout_comparison"]["common_record_offsets"]]
        self.assertEqual([cap + r for r in records], [0x1004A860 + 1020 * i for i in range(6)])
        for key, value in (("ordinary_slot4_planes", [self.jpeg["replay"]["b2y_to_scaler_planes"]]),
                           ("jpeg_input_descriptors", [0x21CC, 0x21B0])):
            with self.subTest(field=key), self.assertRaises(ValueError):
                model.check_layout(prep, {**hist, key: value}, self.jpeg, self.store, cap)

    def test_attached_pool_intersections(self):
        hist = read("buffer-history")["synthetic_a32"]
        pool = set(hist["attached_pool_reissued_pointers"])
        streams = self.jpeg["replay"]["synthetic_streams"]
        self.assertEqual(pool & {r["destination"] // 16 * 16 for r in streams},
                         {0x86001000, 0x86002000})
        self.assertEqual(pool & {r["store_source"] for r in streams}, {0x86002000})
        self.assertFalse(pool.intersection(self.jpeg["replay"]["aligned_destination_layout"]))
        altered = deepcopy(self.jpeg)
        row = altered["replay"]["synthetic_streams"][0]
        row["store_source"] = row["programmed_mmio"][3]
        with self.assertRaises(ValueError):
            model.pool_matches(hist, altered)

    def test_layout_control_is_not_a_single_flag_comparison(self):
        alt = read("alternate-buffers")["synthetic_a32"]
        for key in ("primary_span_flag", "add_job_offset_flag", "reserved_prefix_flag", "separate_flag"):
            changed = deepcopy(alt)
            changed["jpeg_layouts"][-1][key] ^= 1
            with self.subTest(field=key), self.assertRaises(ValueError):
                model.check_controls(changed, self.bridge)
        alt["jpeg_initial_gates"][-1]["calls_retry_path"] = False
        with self.assertRaises(ValueError):
            model.check_controls(alt, self.bridge)

    def test_equal_requests_do_not_imply_two_completions(self):
        shared = self.bridge["connected_cases"][1]
        self.assertEqual(len(shared["codec_completions"]), 1)
        self.assertEqual({(r["address"], r["length"]) for r in shared["requests"]},
                         {(0x11000010, 5497)})
        self.assertEqual(self.report["bridge_cases"]["shared"]["second_request_minus_capacity_inputs"],
                         [-2695, 1401])
        for path, value in (
            (("requests", 1, "record_offset"), 0xA860),
            (("requests", 1, "length"), 4096),
            (("native_length_writes", 1, 3), 5497),
            (("native_length_writes", 2, 0), 0x65E178),
            (("codec_completions", 0, "stream"), 1),
            (("codec_completions", 0, "native_callback_args", 0, 3), 4096),
            (("injected_codec_counts",), [5497, 5497]),
        ):
            case = item = deepcopy(shared)
            for key in path[:-1]:
                item = item[key]
            item[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                model.trace(case, self.jpeg["buffer_layout"], self.store["record_handoff"]["record_offsets"],
                            0x11000003, [8192, 4096])

    def test_small_capacity_cartesian_products(self):
        for a, b in product((1, 2, 15, 16, 17, 32), repeat=2):
            split = set(product(range(1, a + 1), range(1, b + 1)))
            shared = {(n, n) for n in range(1, a + 1)}
            result = model.length_model(0x11000003, [a, b])
            self.assertEqual(len(split & shared), result["ambiguous_pairs"])
            self.assertEqual(len(split - shared), result["split_only_pairs"])
            self.assertEqual(len(shared - split), result["shared_only_pairs"])

    def test_second_request_counterexample(self):
        result = self.report["conditional_model"]
        witness = result["unknown_base_witness"]

        def round_up(v):
            return v + (-v % 16)

        first_shared = round_up(int(witness["shared_base"], 16))
        first_split = round_up(int(witness["split_base"], 16))
        self.assertNotEqual(first_shared, first_split)
        self.assertEqual(first_shared, round_up(first_split + 8192))
        paired = {(first_shared, n, n) for n in range(1, 8193)}
        overlap = {(a, x, y) for a, x, y in paired if x <= 8192 and y <= 4096}
        self.assertEqual(len(overlap), witness["same_second_request_and_both_lengths"])
        self.assertIn((0x11000010, 4096, 4096), overlap)
        self.assertNotIn((0x11000010, 4097, 4097), overlap)
        self.assertEqual(result["split_only_pairs"] + len(overlap), 8192 * 4096)
        self.assertEqual(result["shared_only_pairs"] + len(overlap), 8192)
