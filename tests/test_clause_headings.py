"""The headings of a mapping's sections: what scripts/validate_json.py says when they and the clauses disagree."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
from validate_json import heading_faults, under  # noqa: E402


def mapping(titles, *clauses):
    return {"metadata": {"clause_group_titles": titles}, "clauses": [c if isinstance(c, dict) else {"id": c} for c in clauses]}


class ClauseHeadings(unittest.TestCase):
    def test_a_file_without_headings_passes(self):
        self.assertEqual(heading_faults({"metadata": {}, "clauses": [{"id": "1.1"}]}), [])

    def test_a_number_sits_under_its_own_part_only(self):
        self.assertTrue(under("A.5.1", "A.5"))
        self.assertTrue(under("EDM01", "EDM"))
        self.assertFalse(under("A.51", "A.5"))
        self.assertFalse(under("10.1", "1"))
        self.assertFalse(under("SPM-01", "SP"))

    def test_headings_by_number_by_section_and_after_a_leading_word_pass(self):
        self.assertEqual(heading_faults(mapping({"A.5": "Organisation", "A.6": "People"}, "A.5.1", "A.6.2")), [])
        self.assertEqual(heading_faults(mapping({"II": "Risk"}, {"id": "Art.5(1)", "section": "II"})), [])
        self.assertEqual(heading_faults(mapping({"1": "Inventory"}, "CIS 1.1")), [])

    def test_a_chapter_above_headed_sections_passes(self):
        self.assertEqual(heading_faults(mapping({"3": "Protection", "3.1": "Access"}, "3.1.1", "3.2.1")), [])
        self.assertEqual(heading_faults(mapping({"3": "Protection", "3.1": "Access"}, "3.1.1")), [])

    def test_a_clause_with_no_heading_is_named(self):
        self.assertEqual(heading_faults(mapping({"4": "Scope"}, "4.1", "5.1")), ["clause_group_titles has no heading for 1 clauses, such as 5.1"])

    def test_a_heading_with_no_clause_is_named(self):
        self.assertEqual(heading_faults(mapping({"4": "Scope", "9": "Checks"}, "4.1")), ["clause_group_titles names 9, and no clause sits there"])


if __name__ == "__main__":
    unittest.main()
