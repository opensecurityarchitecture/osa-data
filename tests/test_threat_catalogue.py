"""The threat catalogue: a number for each threat that stays, one place for each source entry, and a version."""
import copy
import json
import re
import sys
import unittest
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import versions  # noqa: E402

BOOK = json.loads((ROOT / versions.CATALOGUE).read_text(encoding="utf-8"))
THREATS = BOOK["threats"]
IDS = {"ATT&CK": r"T\d{4}(\.\d{3})?", "CAPEC": r"CAPEC-\d+", "ATLAS": r"AML\.T\d{4}(\.\d{3})?", "BSI": r"G 0\.\d+",
       "VERIS": r"(hacking|malware|social|misuse|physical|error|environmental)\..+"}


class TheCatalogue(unittest.TestCase):
    def test_each_number_and_name_is_there_once_and_no_number_is_missing(self):
        numbers = [t["id"] for t in THREATS] + list(BOOK["retired"])
        self.assertEqual(sorted(numbers), [f"TH-{n:03d}" for n in range(1, len(numbers) + 1)])
        names = [t["name"].lower() for t in THREATS]
        self.assertEqual(len(set(names)), len(names))

    def test_each_threat_has_its_parts(self):
        for t in THREATS:
            with self.subTest(t["id"]):
                self.assertIn(t["kind"], ("attack", "mistake", "failure", "misuse", "governance"))
                for part in ("definition", "rationale", "group"):
                    self.assertTrue(t[part].strip())
                self.assertTrue(t["definition"].endswith("."))
                self.assertTrue(t["sources"])
                # OSA's own are the ones that no source has precisely
                relations = {s["relation"] for s in t["sources"]}
                self.assertEqual(bool(relations & {"exact", "narrower"}) or t.get("osa", False), True)
                if t.get("osa"):
                    self.assertNotIn("exact", relations)

    def test_a_source_entry_is_the_same_as_one_threat_at_most(self):
        where = defaultdict(list)
        for t in THREATS:
            for s in t["sources"]:
                self.assertRegex(s["id"], f"^{IDS[s['catalogue']]}$")
                self.assertIn(s["relation"], ("exact", "narrower", "broader", "related"))
                where[s["catalogue"], s["id"]].append(s["relation"])
        self.assertEqual([k for k, found in where.items() if found.count("exact") > 1], [])

    def test_the_figures_are_counted(self):
        self.assertEqual((BOOK["figures"]["entries"], BOOK["figures"]["ownToOSA"]), (len(THREATS), sum("osa" in t for t in THREATS)))
        self.assertEqual([s["catalogue"] for s in BOOK["sources"]], list(IDS))
        for s in BOOK["sources"]:
            self.assertTrue(s["notice"] and s["licence"] and re.match("https://", s["licenceUrl"]))


class ItsVersion(unittest.TestCase):
    def after(self, change, version="1.3"):
        new = copy.deepcopy(BOOK)
        new["metadata"]["status"] = "active"
        old = copy.deepcopy(new)
        change(new["threats"])
        facts, says = versions.what_changed(old, new)
        return (versions.next_version(version, new, facts) if says else None), says

    def test_a_threat_or_a_name_or_a_link_raises_the_first_number(self):
        self.assertEqual(self.after(lambda t: t.pop(0)), ("2.0", "1 threat removed (TH-001)."))
        self.assertEqual(self.after(lambda t: t[1].update(name="Another name")), ("2.0", "1 threat renamed (TH-002)."))
        self.assertEqual(self.after(lambda t: t[2]["sources"].pop()), ("2.0", "1 threat with other links (TH-003)."))

    def test_words_raise_the_second(self):
        self.assertEqual(self.after(lambda t: t[1].update(definition="In other words.")), ("1.4", "Changed: descriptions."))
        self.assertEqual(self.after(lambda t: None), (None, ""))

    def test_a_draft_stays_at_0(self):
        new = copy.deepcopy(BOOK)
        new["metadata"]["status"] = "draft"
        self.assertEqual(versions.next_version("0.1", new, {"threats_added": ["TH-257"]}), "0.2")


if __name__ == "__main__":
    unittest.main()
