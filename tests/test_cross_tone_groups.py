"""Firmware-free checks of Cross Processing tone classes. SPDX-License-Identifier: GPL-2.0-only"""

from collections import Counter
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_tone_groups as tone
from check_cross_selection import choose


def data(name):
    return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))


class CrossToneGroups(unittest.TestCase):
    def test_common_grid(self):
        record = data("cross-tone-groups.json")["grid"]
        model = tone.Engine.load()
        signatures = Counter(tone.tone_key(*case) for case in tone.grid())
        self.assertEqual(signatures.pop(None), 45)
        self.assertEqual(len(signatures), 45)
        self.assertEqual(set(signatures.values()), {9})
        common = {tuple(tone.common_curve(model, key)) for key in [None, *signatures]}
        self.assertEqual(len(common), 46)
        self.assertEqual(len(common), record["distinct_common"])
        self.assertEqual(record["distinct_rgby"], len(common) * 6)
        self.assertEqual(record["distinct_expanded"], 276)
        self.assertEqual(record["tone_cases"], 450)
        self.assertEqual(record["split_cases"], 2700)
        self.assertEqual(record["common_values"], 450 * 256)
        self.assertEqual(record["rgby_values"], 2700 * 1024)
        self.assertEqual(record["expanded_values"], 2700 * 5120)

    def test_observed_partition(self):
        record = data("cross-tone-groups.json")
        saved = data("cross-selection.json")
        self.assertEqual(record["decoded_sha256"], saved["decoded_sha256"])
        self.assertEqual(record["selection_sha256"], saved["rgby_sha256"])
        self.assertEqual(record["observed"]["counters"], 256)
        # Collapse repeated internal records by offset without distributing their contents.
        settings, by_key, by_hash = {}, {}, {}
        for i, digest in enumerate(saved["rgby_sha256_by_counter"]):
            off, row = choose(i)
            self.assertEqual(settings.setdefault((off, row), digest), digest)
            if row is not None:
                key = tone.tone_key(row[0], row[3] - 4, row[4] - 4), row[6:]
                self.assertEqual(by_key.setdefault(key, digest), digest)
                self.assertEqual(by_hash.setdefault(digest, key), key)
        self.assertEqual(len(by_key), 120)
        self.assertEqual(len(settings), 160)
        self.assertEqual(tone.histogram(settings.values()),
                         {"1": 97, "2": 19, "3": 4, "4": 2, "5": 1})
        self.assertEqual(sum(choose(i)[1] is not None and choose(i)[1][0] == 6
                             for i in range(256)), saved["mode_counts"]["6"])
        for label, reversal in (("regular", False), ("reversal", True)):
            part = [h for (_, row), h in settings.items() if bool(row and row[0] == 6) == reversal]
            observed = record["observed"][label]
            self.assertEqual(len(part), observed["settings"])
            self.assertEqual(len(set(part)), observed["rgby"])
            self.assertEqual(tone.histogram(part), observed["group_size_histogram"])
