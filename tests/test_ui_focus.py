"""Public menu fixture audit. SPDX-License-Identifier: GPL-2.0-only"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_ui_focus as audit


def record(name):
    return json.loads((ROOT / "analysis" / f"{name}.json").read_bytes())


class FocusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.analyze()
        cls.code = (ROOT / "verify_color_ui.py").read_text(encoding="utf-8")
        cls.color = record("color-ui")

    def test_snapshot_and_phases(self):
        self.assertEqual(self.report, record("ui-focus"))
        checks = self.report["checks"]
        self.assertEqual(checks["picture_and_caption_comparisons_across_phases"], 28)
        self.assertEqual([a - b for a, b in zip(checks["after_choice_and_reverse"],
                                                 checks["after_depart"])], [1, 1, 0, 50])

    def test_checkpoints_and_fixture(self):
        for old, new in (('run(0x6D5EC4, screen, 0)', 'CHOICES[initial]'),
                         ('write(widgets[ROOT + 1], BASE + WRAPPER_VTABLE[3])', 'pass'),
                         ('(ROOT + 1, HELP[chosen])', '(ROOT + 1, HELP[0])'),
                         ('(0x54, 0x56)', '(0x56, 0x54)'),
                         ('[100, 150]', '[100, 100]')):
            with self.subTest(old=old), self.assertRaises(ValueError):
                audit.focus_checks(self.code.replace(old, new))

    def test_focus_mismatch(self):
        for key, value in (("chosen", True), ("focus", None)):
            color = deepcopy(self.color)
            color["original_a32"]["lifecycle_cases"][0][key] = value
            with self.assertRaises(ValueError):
                audit.selections(color)
        color = deepcopy(self.color)
        color["resources"][-1]["widget"] = 0x01913001
        with self.assertRaises(ValueError):
            audit.selections(color)

    def test_exclusivity_counterexample(self):
        model = self.report["help_model"]
        states = model["after_choice_and_reverse"]
        self.assertEqual({s[:2] for s in states}, {"01"})
        self.assertEqual({s.count("1") for s in states}, {1, 2})
        self.assertEqual(model["matching_two_phase_pairs"], 2 ** (6 - 2))

    def test_predict_from_each_record(self):
        prediction = self.report["lookup"]["unverified_predictions"]
        for r in self.color["resources"]:
            delta = r["widget"] - 0x01913001
            self.assertEqual(r["record"] - 20 * delta, int(prediction["record"], 16))
            self.assertEqual(r["setup"] + 8 - 24 * delta, int(prediction["lookup_call"], 16))
        self.assertEqual(set(prediction["id_load_if_observed_gaps_repeat"]), {"0x437c40", "0x437c44"})

    def test_call_spacing_does_not_fix_literal_spacing(self):
        shift = record("superresolution-menu")
        code = (ROOT / "verify_superresolution_menu.py").read_bytes()
        rows = audit.pixel_shift(code, shift)
        self.assertEqual([b[2] - a[2] for a, b in zip(rows, rows[1:])], [24, 24, 24])
        self.assertEqual([b[1] - a[1] for a, b in zip(rows, rows[1:])], [28, 20, 24])
        changed = deepcopy(rows)
        w, a, c = changed[0]
        changed[0] = w, a, c + 4
        with self.assertRaises(ValueError):
            audit.geometry(self.color, record("ui-resources"), changed)
