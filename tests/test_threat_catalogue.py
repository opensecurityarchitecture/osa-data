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
import pattern_tools  # noqa: E402
import versions  # noqa: E402

BOOK = json.loads((ROOT / versions.CATALOGUE).read_text(encoding="utf-8"))
THREATS = BOOK["threats"]
IDS = {"ATT&CK": r"T\d{4}(\.\d{3})?", "CAPEC": r"CAPEC-\d+", "ATLAS": r"AML\.T\d{4}(\.\d{3})?", "BSI": r"G 0\.\d+",
       "VERIS": r"(hacking|malware|social|misuse|physical|error|environmental)\..+"}


class TheCatalogue(unittest.TestCase):
    def test_each_number_and_name_is_there_once_and_no_number_is_missing(self):
        for family in BOOK["families"]:
            mine = [t["id"] for t in THREATS if t["family"] == family["code"]]
            self.assertEqual(mine, sorted(mine))   # a new one comes last
            numbers = sorted(mine + [i for i in BOOK["retired"] if i.startswith(f"TH-{family['code']}-")])
            self.assertEqual(numbers, [f"TH-{family['code']}-{n:02d}" for n in range(1, len(numbers) + 1)])
        names = [t["name"].lower() for t in THREATS]
        self.assertEqual(len(set(names)), len(names))

    def test_a_family_has_one_kind_and_a_code_no_control_family_has(self):
        controls = {c["id"][:2] for c in json.loads((ROOT / "data/controls/_manifest.json").read_text(encoding="utf-8"))["controls"]}
        codes = [f["code"] for f in BOOK["families"]]
        self.assertEqual((len(set(codes)), set(codes) & controls), (len(codes), set()))
        self.assertEqual({(t["family"], t["group"], t["kind"]) for t in THREATS}, {(f["code"], f["name"], f["kind"]) for f in BOOK["families"]})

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

    def test_each_threat_has_its_main_controls(self):
        controls = {c["id"]: c for f in (ROOT / "data/controls").glob("[A-Z]*.json") for c in [json.loads(f.read_text(encoding="utf-8"))]}
        for t in THREATS:
            with self.subTest(t["id"]):
                ids = [c["id"] for c in t["controls"]]
                self.assertEqual(len(set(ids)), len(ids))
                self.assertTrue(1 <= len(ids) <= 8)
                for c in t["controls"]:
                    control = controls[c["id"]]
                    self.assertFalse(control["withdrawn"])
                    self.assertIn(control["function"], ("preventative", "detective", "corrective"))
                    self.assertLessEqual(set(c.get("alsoIn", ["CTID"])), {"CTID", "ATT&CK ICS"})
        # A policy stands behind every control, so it is no threat's main one
        self.assertEqual([t["id"] for t in THREATS if any(c["id"].endswith("-01") for c in t["controls"])], [])

    def test_a_pattern_beside_the_catalogue(self):
        entries = [{"id": "TH-A", "controls": [{"id": "AC-02"}, {"id": "AC-03"}]}, {"id": "TH-B", "controls": [{"id": "AC-02"}]}, {"id": "TH-C", "controls": [{"id": "CP-09"}]}]
        pattern = {"controls": [{"id": "AC-02"}], "threats": [{"catalogueId": "TH-A"}]}
        self.assertEqual(pattern_tools.beside_the_catalogue(pattern, entries), ({"TH-A": ["AC-03"]}, ["TH-B"]))

    def test_the_figures_are_counted(self):
        links = [c for t in THREATS for c in t["controls"]]
        by_hand = BOOK["figures"]["controls"]["addedByHand"]
        self.assertEqual(BOOK["figures"]["controls"], {"addedByHand": by_hand, "links": len(links), "different": len({c["id"] for c in links}), "linksAlsoPublished": sum("alsoIn" in c for c in links)})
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
        self.assertEqual(self.after(lambda t: t.pop(0)), ("2.0", "1 threat removed (TH-SE-01)."))
        self.assertEqual(self.after(lambda t: t[1].update(name="Another name")), ("2.0", "1 threat renamed (TH-SE-02)."))
        self.assertEqual(self.after(lambda t: t[2]["sources"].pop()), ("2.0", "1 threat with other links (TH-SE-03)."))

    def test_another_control_raises_the_first_number(self):
        self.assertEqual(self.after(lambda t: t[0]["controls"].pop()), ("2.0", "1 threat with other controls (TH-SE-01)."))

    def test_a_new_number_is_the_same_threat(self):
        def number(threats):
            threats[0].update(id="TH-SE-77", was="TH-SE-01")
        self.assertEqual(self.after(number), ("2.0", "1 threat has a new number, with the family in it."))

    def test_words_raise_the_second(self):
        self.assertEqual(self.after(lambda t: t[1].update(definition="In other words.")), ("1.4", "Changed: descriptions."))
        self.assertEqual(self.after(lambda t: None), (None, ""))

    def test_a_draft_stays_at_0(self):
        new = copy.deepcopy(BOOK)
        new["metadata"]["status"] = "draft"
        self.assertEqual(versions.next_version("0.1", new, {"threats_added": ["TH-SE-99"]}), "0.2")


if __name__ == "__main__":
    unittest.main()
