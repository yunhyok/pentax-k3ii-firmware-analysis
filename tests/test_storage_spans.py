"""Independent checks for public storage spans. SPDX-License-Identifier: GPL-2.0-only"""

from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_storage_spans as model


def read(name):
    return json.loads((ROOT / "analysis" / f"{name}.json").read_bytes())


class StorageSpans(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = model.analyze()
        cls.exif = read("exif-output")
        cls.a = read("filesystem-backend")["numeric"]
        cls.b = read("backend-b")["cases"]
        cls.sd = read("sd-controller")

    def test_snapshot_and_incomparable_addresses(self):
        self.assertEqual(self.result, read("storage-spans"))
        x = self.result["separate_exif_and_filesystem"]
        self.assertEqual(x["exif_handle_address_length"], ["0x2468", "0x10006000", 47])
        self.assertEqual(x["separate_wrapper_handle_address_length"], ["0x5", "0x10004000", 47])
        altered = deepcopy(self.exif)
        altered["numeric"]["cases"][5]["calls"][-1]["args"][1] = 0x10004000
        with self.assertRaises(ValueError):
            model.exif_boundary(altered, self.a)
        altered = deepcopy(self.a)
        altered["partial_sector"]["cache_sha256"] = self.b[1]["writes"][0]["buffer_sha256"]
        with self.assertRaises(ValueError):
            model.exif_boundary(self.exif, altered)

    def test_shape_matches_independent_sector_intersections(self):
        for start in (0, 1, 7, 511):
            for n in range(4096 - start + 1):
                expected = []
                for i in range(8):
                    lo, hi = i * 512, (i + 1) * 512
                    covered = min(start + n, hi) - max(start, lo)
                    if covered <= 0:
                        continue
                    if covered < 512:
                        expected.append((288 + i, 1, 0x10020000))
                    elif expected and expected[-1][2] != 0x10020000:
                        a, count, p = expected[-1]
                        expected[-1] = (a, count + 1, p)
                    else:
                        expected.append((288 + i, 1, 0x10010000 + lo - start))
                self.assertEqual(tuple(expected), model.b_shape(start, n), (start, n))
        for bad in [(-1, 1), (512, 1), (7, 4090), (7, -1)]:
            with self.assertRaises(ValueError):
                model.b_shape(*bad)

    def test_cache_table_does_not_identify_content(self):
        mixed = self.b[2]
        self.assertEqual(mixed["mmio"][0], mixed["mmio"][10])
        self.assertNotEqual(mixed["writes"][0]["buffer_sha256"], mixed["writes"][2]["buffer_sha256"])
        self.assertEqual(len({str(self.b[i]["mmio"]) for i in (1, 3, 4)}), 1)
        for path, value in [
            ((2, "writes", 2, "buffer_sha256"), mixed["writes"][0]["buffer_sha256"]),
            ((2, "writes", 1, "source"), 0x10010000),
            ((2, "mmio", 5, "adma_table_sha256"), mixed["mmio"][0]["adma_table_sha256"]),
            ((2, "mmio", 13, 1), "0x120"),
            ((4, "reads"), self.b[3]["reads"]),
            ((5, "mmio"), self.b[0]["mmio"]),
        ]:
            cases = node = deepcopy(self.b)
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                model.backend_b(cases)

    def test_mixed_shape_endpoints_and_hash_identity(self):
        shape = model.b_shape(7, 1030)
        self.assertEqual(shape, ((288, 1, 0x10020000), (289, 1, 0x100101F9), (290, 1, 0x10020000)))
        self.assertEqual([n for n in range(4090) if model.b_shape(7, n) == shape], list(range(1018, 1529)))
        self.assertEqual(model.b_shape(7, 1017), shape[:2])
        self.assertEqual(model.b_shape(7, 1529)[-1], (289, 2, 0x100101F9))
        altered = deepcopy(self.b[2])
        altered["count"] = 1029
        with self.assertRaises(ValueError):
            model.infer_counts(altered)

    def test_all_uniform_fills_by_direct_comparison(self):
        # Build just the last sector for each possible old byte, without
        # using the reproduction code's adjacent-byte counting rule.
        result = self.result["conditional_b_model"]
        data = bytes((7 * i + 3) & 255 for i in range(1017, 1528))
        hist = Counter()
        all_tails = {}
        for value in range(256):
            old = bytes([value]) * 512
            tails = [data[:n] + old[n:] for n in range(1, 512)]
            hist[str(511 - len(set(tails)))] += 1
            if value in (0, 204):
                all_tails[value] = tails
        self.assertEqual(hist, {"1": 2, "2": 254})
        self.assertEqual(dict(hist), result["uniform_fills_by_indistinguishable_adjacent_pairs"])
        cc = all_tails[204]
        same = [[i + 1018, i + 1019] for i in range(510) if cc[i] == cc[i + 1]]
        self.assertEqual(same, [[1199, 1200], [1455, 1456]])
        self.assertEqual(same, result["identical_byte_groups"])
        self.assertEqual(len(set(cc)), result["distinct_buffer_sequences"])
        self.assertEqual(len(set(zip(cc, all_tails[0]))), result["two_fill_model"]["recovered_counts"])
        self.assertEqual(len(set(zip(cc, all_tails[0]))), 511)

    def test_command_coverage_in_bytes(self):
        for kind, total_rows in (("nested", 513), ("without_callback_limit", 512)):
            s = self.result["block_splits"]["conditional_model"][kind]
            byte_offset = 0
            for source, lba, n, rows in zip(s["sources"], s["lbas"], s["blocks"], s["active_rows"], strict=True):
                self.assertEqual(int(source, 16) - 0x10004000, byte_offset)
                self.assertEqual((int(lba, 16) - 256) * 512, byte_offset)
                self.assertEqual(rows, (n + 127) // 128)
                byte_offset += 512 * n
            self.assertEqual(byte_offset, 32 * 1024 * 1024)
            self.assertEqual(sum(s["active_rows"]), total_rows)
        self.assertEqual(model.descriptors(0x10010000, 128).hex(), "2300000000000110")
        self.assertEqual(model.descriptors(0x10010000, 129).hex(), "21000000000001102300000200000210")

    def test_split_boundaries_and_status_controls(self):
        changed = deepcopy(self.a)
        changed["block_chunks"][2]["calls"][1]["source"] += 512
        with self.assertRaises(ValueError):
            model.split_check(changed, self.sd)
        for name, path, value in [
            ("write-rechunk-65535", ("descriptor_tables", 1, "sha256"), "0" * 64),
            ("write-rechunk-65535", ("mmio_writes", 10, 1), "0x9235"),
            ("write-adma-error", ("return",), 1),
            ("write-adma-error", ("wait_masks", 1), "0x2"),
        ]:
            sd = deepcopy(self.sd)
            node = next(c for c in sd["original_code"]["cases"] if c["name"] == name)
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                model.split_check(self.a, sd)
