"""The permanent framework numbers: what scripts/validate_json.py says when the register and the coverage files disagree."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from validate_json import number_faults  # noqa: E402

RETIRED = {"framework_id": "old", "added": "2026-02-19", "name": "Old rules", "retired": "2026-11-01", "replaced_by": "FM-001", "note": "Replaced."}


class FrameworkNumbers(unittest.TestCase):
    def setUp(self):
        self.register = {"FM-001": {"framework_id": "a", "added": "2026-02-05"}, "FM-002": dict(RETIRED), "FM-003": {"framework_id": "b", "added": "2026-10-03"}}
        self.coverage = {"a": "FM-001", "b": "FM-003"}

    def says(self, words):
        faults = number_faults(self.register, self.coverage)
        self.assertEqual(len(faults), 1, faults)
        self.assertIn(words, faults[0])

    def test_a_register_in_step_with_the_files_passes(self):
        self.assertEqual(number_faults(self.register, self.coverage), [])

    def test_a_new_mapping_is_told_the_next_number(self):
        self.coverage["c"] = None
        self.says("The next free one is FM-004")

    def test_a_file_with_another_number_is_refused(self):
        self.coverage["b"] = "FM-002"
        self.says("its coverage file says FM-002, framework-numbers.json says FM-003")

    def test_a_number_stays_when_its_mapping_is_deleted(self):
        del self.coverage["b"]
        self.says("keep the number")

    def test_a_deleted_number_leaves_a_gap(self):
        del self.register["FM-002"]
        self.says("FM-003 where FM-002 belongs")

    def test_a_retired_number_has_no_mapping(self):
        self.coverage["old"] = "FM-002"
        self.says("FM-002 is retired, but old has a coverage file")

    def test_a_retired_number_names_what_replaced_it(self):
        del self.register["FM-002"]["replaced_by"]
        self.says("needs replaced_by")

    def test_a_replacement_is_a_number_in_use(self):
        self.register["FM-002"]["replaced_by"] = "FM-009"
        self.says("FM-009, which is not a number in use")

    def test_a_number_has_the_day_it_was_added(self):
        del self.register["FM-003"]["added"]
        self.says("FM-003 needs `added`")

    def test_the_days_run_in_the_order_of_the_numbers(self):
        self.register["FM-003"]["added"] = "2026-02-06"
        self.says("FM-003 was added on 2026-02-06, before the number ahead of it (2026-02-19)")

    def test_a_framework_has_one_number(self):
        self.register["FM-004"] = {"framework_id": "a", "added": "2026-10-03"}
        self.assertTrue(any("a has two numbers" in fault for fault in number_faults(self.register, self.coverage)))


if __name__ == "__main__":
    unittest.main()
