"""SP-000, the style guide, states the limits that the rules check. When a limit moves, the guide moves with it."""

import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import check_patterns as rules  # noqa: E402

GUIDE = json.loads(next(rules.PATTERNS.glob("SP-000-*.json")).read_text(encoding="utf-8"))
SECTIONS = dict(area.split(": ", 1) for area in GUIDE["content"]["keyControlAreas"])
STEP = json.loads((rules.PATTERNS.parent / "schema" / "pattern.schema.json").read_text(encoding="utf-8"))["properties"]["architecture"]["properties"]["flows"]["items"]["properties"]

# The guide's name for each size, where it is not the rule's own
NAMES = {"People": "actors", "Key control areas": "keyControlAreas", "When to use": "indications", "When not to use": "contraIndications",
         "Typical challenges": "typicalChallenges", "Threat resistance": "threatResistance"}


class StyleGuide(unittest.TestCase):
    def test_the_sizes_are_the_ones_the_rules_check(self):
        stated = {}
        for name, low, high in re.findall(r"- \*\*(.+?)\*\*: ([\d,]+) to ([\d,]+)", SECTIONS["Sizes"]):
            stated[NAMES.get(name, name.lower())] = (int(low.replace(",", "")), int(high.replace(",", "")))
        self.assertEqual(stated.pop("summary"), (30, 80))
        self.assertEqual(stated, {**rules.SIZES, **rules.WORDS})
        self.assertIn(f"- **Longest sentence**: {rules.LONGEST_SENTENCE} words", SECTIONS["Sizes"])

    def test_the_length_of_a_step_is_the_one_the_schema_allows(self):
        self.assertIn(f"at most {STEP['note']['maxLength']} characters", SECTIONS["Steps and tests"])
        self.assertIn(f"at most {STEP['test']['maxLength']} characters", SECTIONS["Steps and tests"])

    def test_the_guide_keeps_its_own_rules_on_words(self):
        for text in rules.texts([GUIDE["description"], GUIDE["content"]]):
            self.assertIsNone(rules.UNWANTED.search(text), text)
            for sentence in re.split(r"(?<=[.!?:])\s+", re.sub(r"\]\([^)]*\)", "]", text)):
                self.assertLessEqual(len(sentence.split()), rules.LONGEST_SENTENCE, sentence)

    def test_each_example_belongs_to_a_section_and_shows_a_change(self):
        for section, examples in GUIDE["examples"].items():
            self.assertIn(section, SECTIONS)
            for example in examples:
                self.assertEqual(len(example.split(" → ")), 2, example)


if __name__ == "__main__":
    unittest.main()
