"""Versions: which number goes up for which change, what the record says, and that it fits the files."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import versions  # noqa: E402

PATTERN = {
    "id": "SP-901", "title": "A made-up pattern", "metadata": {"status": "active", "reviewers": [], "dateModified": "2026-12-01"},
    "content": {"description": "What it does.", "tradeOffs": [{"choice": "Buy it"}]},
    "controls": [{"id": "AC-02", "name": "Account Management", "emphasis": "CRITICAL"}, {"id": "AU-06", "name": "Audit Record Review", "emphasis": "STANDARD"}],
    "threats": [{"id": "T-XX-001", "name": "A stolen password"}],
    "architecture": {"flows": [{"id": "ask", "name": "Ask for access"}, {"id": "check", "name": "Check the request"}], "components": []},
}
MAPPING = {
    "framework_id": "made_up", "framework_number": "FM-901", "framework_name": "A made-up framework",
    "metadata": {"version": "1.0", "disclaimer": "Ours."}, "summary": {},
    "clauses": [{"id": "1", "title": "Access", "controls": ["AC-02", "IA-02"], "coverage_pct": 80, "rationale": "a", "gaps": "b"},
                {"id": "2", "title": "Logs", "controls": ["AU-06"], "coverage_pct": 60, "rationale": "a", "gaps": "b"}],
}


class WhichNumber(unittest.TestCase):
    def after(self, item, change, version="3.1"):
        new = copy.deepcopy(item)
        change(new)
        facts, says = versions.what_changed(item, new)
        return (versions.next_version(version, new, facts) if says else None), says, facts

    def test_words_raise_the_second_number(self):
        version, says, facts = self.after(PATTERN, lambda p: p["content"].update(description="What it does now."))
        self.assertEqual((version, says), ("3.2", "Changed: description."))
        self.assertEqual(facts, {"reworded": ["description"]})

    def test_a_few_words_in_many_parts_are_not_most_of_the_text(self):
        parts = ["description", "assumptions", "typicalChallenges", "indications", "contraIndications", "threatResistance", "keyControlAreas"]
        long = copy.deepcopy(PATTERN)
        long["content"].update({k: "The office directory. " + "Words that stay as they were. " * 20 for k in parts})

        def few(p):
            p["content"].update({k: p["content"][k].replace("office", "main") for k in parts})
        self.assertEqual(self.after(long, few)[1], "Changed: a few words, in 7 parts.")

        def rewrite(p):
            p["content"].update({k: "Something else altogether, said at some length. " * 20 for k in parts})
        self.assertEqual(self.after(long, rewrite)[1], "Changed: most of the text.")

    def test_a_control_raises_the_first_and_is_named(self):
        version, says, facts = self.after(PATTERN, lambda p: p["controls"].pop())
        self.assertEqual((version, says), ("4.0", "1 control removed (AU-06)."))
        self.assertEqual(facts, {"controls_removed": ["AU-06"]})

    def test_the_weight_of_a_control_is_a_fact(self):
        version, says, _ = self.after(PATTERN, lambda p: p["controls"][1].update(emphasis="CRITICAL"))
        self.assertEqual((version, says), ("4.0", "The weight of 1 control changed (AU-06)."))

    def test_a_step_is_named_and_a_new_order_counts(self):
        version, says, _ = self.after(PATTERN, lambda p: p["architecture"]["flows"].append({"id": "end", "name": "End the session"}))
        self.assertEqual((version, says), ("4.0", "1 step added (End the session)."))
        version, says, _ = self.after(PATTERN, lambda p: p["architecture"]["flows"].reverse())
        self.assertEqual((version, says), ("4.0", "The steps are in a new order."))

    def test_a_threat_and_words_are_both_told(self):
        def change(p):
            p["threats"].append({"id": "T-XX-002", "name": "A lost laptop"})
            p["content"]["tradeOffs"][0]["choice"] = "Rent it"
        version, says, _ = self.after(PATTERN, change)
        self.assertEqual((version, says), ("4.0", "1 threat added (A lost laptop). Also changed: trade-offs."))

    def test_a_place_on_the_map_is_not_a_change_of_wording(self):
        version, says, _ = self.after(PATTERN, lambda p: p["threats"][0].update(at="ask", steps=["check"]))
        self.assertEqual((version, says), ("3.2", "Changed: where the threats strike on the map."))
        version, says, _ = self.after(PATTERN, lambda p: p["threats"][0].update(at="ask", steps=["check"], name="A password that somebody stole"))
        self.assertEqual((version, says), ("3.2", "Changed: wording of the threats."))

    def test_what_nobody_sees_changes_nothing(self):
        def change(p):
            p["metadata"].update(dateModified="2026-12-26", version="9.9", release="26.12")
            p["controls"][0]["name"] = "Another name"
            p["threats"][0]["stoppedBy"] = []
        self.assertIsNone(self.after(PATTERN, change)[0])

    def test_a_draft_stays_below_one_and_leaves_as_one(self):
        draft = copy.deepcopy(PATTERN)
        draft["metadata"]["status"] = "draft"
        self.assertEqual(self.after(draft, lambda p: p["controls"].pop(), "0.4")[0], "0.5")
        version, says, _ = self.after(draft, lambda p: p["metadata"].update(status="active", reviewers=["Spinoza"]), "0.4")
        self.assertEqual((version, says), ("1.0", "Reviewed by Spinoza, and no longer a draft."))

    def test_matches_and_coverage_raise_the_first(self):
        def change(m):
            m["clauses"][0].update(controls=["AC-02", "AC-03", "AC-06"], coverage_pct=70)
        version, says, facts = self.after(MAPPING, change, "2.0")
        self.assertEqual(version, "3.0")
        self.assertEqual(says, "2 matches added and 1 removed. 1 coverage figure changed. Average coverage 65.0%, from 70.0%.")
        self.assertEqual(facts, {"matches_added": 2, "matches_removed": 1, "coverage_changed": 1, "average_coverage": {"from": 70.0, "to": 65.0}})

    def test_a_reworded_clause_or_note_raises_the_second(self):
        self.assertEqual(self.after(MAPPING, lambda m: m["clauses"][0].update(gaps="c"), "2.0")[:2], ("2.1", "Changed: gaps."))
        self.assertEqual(self.after(MAPPING, lambda m: m["metadata"].update(disclaimer="Yours."), "2.0")[:2], ("2.1", "Changed: notes on the mapping."))

    def test_a_first_version(self):
        self.assertEqual(versions.expected(None, MAPPING, [])[0], "1.0")
        draft = copy.deepcopy(PATTERN)
        draft["metadata"]["status"] = "draft"
        self.assertEqual(versions.expected(None, draft, []), ("0.1", {}, "First published, as a draft."))


class TheRecord(unittest.TestCase):
    def test_it_fits_every_file(self):
        here, record = versions.items_here(), versions.read_ledger()
        self.assertEqual(set(here), set(record) - versions.retired())
        for number, (_, item) in here.items():
            top = record[number][0]
            self.assertEqual((top["version"], top["date"]), (item["metadata"]["version"], item["metadata"]["dateModified"]), number)

    def test_every_version_says_what_changed_and_where_an_earlier_one_is(self):
        for number, rows in versions.read_ledger().items():
            for i, row in enumerate(rows):
                self.assertTrue(row["says"].endswith("."), (number, row))
                self.assertNotIn("—", row["says"])
                self.assertEqual("commit" in row and "file" in row, i > 0, (number, row["version"]))

    def test_the_whole_record_keeps_the_rule(self):
        """The first number goes up for the facts, the second for the words, from 1.0, or from 0.1 for a draft."""
        for number, rows in versions.read_ledger().items():
            versions_of = [tuple(map(int, r["version"].split("."))) for r in reversed(rows)]
            self.assertIn(versions_of[0], [(1, 0), (0, 1)], number)
            for (first, second), after, row in zip(versions_of, versions_of[1:], list(reversed(rows))[1:]):
                facts = set(row.get("changes", {})) - {"reworded"}
                stays_draft = first == 0 and "status" not in facts
                up = not stays_draft and (first == 0 or facts)
                self.assertEqual(after, (first + 1, 0) if up else (first, second + 1), f"{number} {row['version']}")


if __name__ == "__main__":
    unittest.main()
