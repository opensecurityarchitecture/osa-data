"""Each lab's last run in data/labs belongs to its pattern as it is now, step by step."""

import copy
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("lab_results", ROOT / "scripts" / "lab_results.py")
labs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(labs)
VERSIONS = json.loads((ROOT / "data" / "versions.json").read_text(encoding="utf-8"))["items"]
FILES = sorted((ROOT / "data" / "labs").glob("SP-*.json"))


class Labs(unittest.TestCase):
    def test_each_run_matches_its_pattern(self):
        self.assertTrue(FILES)
        for file in FILES:
            lab = json.loads(file.read_text(encoding="utf-8"))
            self.assertEqual(lab["pattern"], file.stem)
            self.assertEqual(labs.faults(lab, labs.pattern_of(file.stem), VERSIONS[file.stem]), [], file.name)

    def test_each_lab_has_its_scenarios(self):
        for file in FILES:
            found = json.loads(file.read_text(encoding="utf-8"))["scenarios"]
            self.assertTrue(found, file.name)
            self.assertEqual(len({s["name"] for s in found}), len(found), file.name)
            for s in found:
                self.assertRegex(s["name"], r"^[a-z0-9-]+$")
                self.assertTrue(s["title"] and ": the " not in s["title"] and s["says"].endswith("."), f"{file.name}: {s['name']}")

    def test_a_wrong_run_is_refused(self):
        lab = json.loads(FILES[0].read_text(encoding="utf-8"))
        pattern, versions = labs.pattern_of(lab["pattern"]), VERSIONS[lab["pattern"]]
        for change, words in ((lambda x: x["steps"].pop(), "not the pattern's"), (lambda x: x.update(passed=1), "checks fail"),
                              (lambda x: x.update(version="0.0"), "no version"), (lambda x: next(s for s in x["steps"] if s["tested"] == "in full").update(tested="in part"), "left to test")):
            wrong = copy.deepcopy(lab)
            change(wrong)
            self.assertTrue(any(words in f for f in labs.faults(wrong, pattern, versions)), words)


if __name__ == "__main__":
    unittest.main()
