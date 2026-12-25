"""The patterns as one graph: what scripts/pattern_graph.py builds, and the questions it answers.

The first tests ask of two made-up patterns, where the right answer is plain to see. The last ones ask
of the real library, and check what must hold as it grows, so a new pattern breaks none of them."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import pattern_graph as pg  # noqa: E402


def part(id, zone="inside", kind="service", **more):
    return {"id": id, "name": id.title(), "zone": zone, "kind": kind, "description": "", **more}


def step(id, a, b, *controls, **more):
    return {"id": id, "from": a, "to": b, "does": id.title(), "note": "", "controls": list(controls), **more}


def threat(id, *controls, technique=None, **more):
    refs = [{"catalogue": "mitre-attack", "id": technique}] if technique else []
    return {"id": id, "name": id, "mitigatedBy": list(controls), "catalogueRefs": refs, **more}


CONTROLS = [{"id": c, "name": c, "compliance_mappings": m} for c, m in {
    "AC-02": {"law": ["Art.1", "Art.2"]}, "IA-02": {"law": ["Art.2"], "other": ["9"]}, "SC-07": {"law": ["Art.3"]}, "SC-28": {}, "AU-06": {}}.items()]
SHOP = {
    "id": "SP-901", "title": "Shop", "metadata": {"status": "published"}, "relatedPatterns": ["SP-902"],
    "controls": [{"id": "AC-02", "emphasis": "critical"}, {"id": "IA-02"}, {"id": "SC-07"}, {"id": "SC-28"}],
    "architecture": {
        "zones": [{"id": "outside", "name": "Outside"}, {"id": "inside", "name": "Inside", "protected": True}],
        "components": [part("admin", "outside", "actor", role="administrator", answersFor=["AC-02", "IA-02", "SC-07", "SC-28"]),
                       part("gateway"), part("firewall", partOf="gateway"), part("shop"), part("store", runsOn="shop")],
        "flows": [step("enter", "admin", "gateway", "IA-02", see="SP-902"), step("run", "gateway", "shop", "AC-02"), step("save", "shop", "store", "SC-28")]},
    "threats": [threat("T-SH-001", "AC-02", "IA-02", technique="T1078.004", at="store"), threat("T-SH-002", "AC-02", "SC-07", technique="T1190"),
                threat("T-SH-003", "SC-28", "SC-07")]}
SIGN_IN = {
    "id": "SP-902", "title": "Sign-in", "metadata": {"status": "draft"}, "controls": [{"id": "IA-02", "emphasis": "critical"}, {"id": "AU-06"}],
    "architecture": {
        "zones": [{"id": "one", "name": "One", "protected": True}],
        "components": [part("person", "one", "actor", role="administrator", answersFor=["IA-02", "AU-06"]), part("service", "one"), part("spare", "one"), part("log", "one")],
        "flows": [step("a", "person", "service", "IA-02"), step("b", "person", "spare", "IA-02"), step("c", "service", "log", "AU-06"), step("d", "spare", "log", "AU-06")]},
    "threats": [threat("T-SI-001", "IA-02", "AU-06", technique="T1078")]}


class MadeUp(unittest.TestCase):
    def setUp(self):
        self.g = pg.from_files([SHOP, SIGN_IN], CONTROLS)

    def test_every_link_joins_two_things_the_graph_has(self):
        self.assertEqual(self.g.loose_ends(), [])
        self.assertLessEqual({kind for _, kind, _ in self.g.links}, set(pg.LINKS))

    def test_steps_keep_their_order_and_their_ends(self):
        self.assertEqual(self.g.out("SP-901/step/enter", "then"), ["SP-901/step/run"])
        self.assertEqual((self.g.out("SP-901/step/save", "from"), self.g.out("SP-901/step/save", "to")), (["SP-901/shop"], ["SP-901/store"]))
        self.assertEqual(self.g.out("SP-901/step/save", "then"), [])

    def test_parts_keep_what_they_belong_to(self):
        self.assertEqual(self.g.out("SP-901/firewall", "part-of"), ["SP-901/gateway"])
        self.assertEqual(self.g.out("SP-901/store", "runs-on"), ["SP-901/shop"])
        self.assertEqual(self.g.back("SP-901/store", "strikes"), ["SP-901/T-SH-001"])

    def test_reach_goes_from_a_technique_and_its_sub_techniques_to_the_clauses(self):
        answer = pg.reach(self.g, "T1078", "law")
        self.assertEqual(answer["threats"], ["SP-901/T-SH-001", "SP-902/T-SI-001"])
        self.assertEqual(answer["clauses"], ["law/Art.1", "law/Art.2"])
        self.assertEqual(pg.reach(self.g, "T1078.004", "law")["patterns"], ["SP-901"])

    def test_duties_add_up_across_patterns(self):
        self.assertEqual(pg.duties(self.g, "administrator"), {"patterns": ["SP-901", "SP-902"], "controls": ["AC-02", "AU-06", "IA-02", "SC-07", "SC-28"]})

    def test_fewest_finds_the_smallest_set(self):
        # AC-02 is in two threats and SC-07 in two, so two controls do. No single one is in all three
        self.assertEqual(len(pg.fewest(self.g, "SP-901")), 2)
        self.assertEqual(len(pg.fewest(self.g, "SP-902")), 1)

    def test_fewest_beats_taking_the_commonest_first(self):
        # SC-07 is in four of the six threats, more than any other. Taking it first gives three controls, and two will do
        threats = [threat("T-1", "AC-02", "SC-07"), threat("T-2", "AC-02", "SC-07"), threat("T-3", "AC-02"), threat("T-4", "IA-02", "SC-07"), threat("T-5", "IA-02", "SC-07"), threat("T-6", "IA-02")]
        g = pg.from_files([{**SHOP, "threats": threats}, SIGN_IN], CONTROLS)
        self.assertEqual(pg.fewest(g, "SP-901"), ["AC-02", "IA-02"])

    def test_only_through_finds_the_single_way_in(self):
        self.assertEqual(pg.only_through(self.g, "SP-901", "gateway"), {"SP-901/admin": ["SP-901/shop", "SP-901/store"]})
        # Two ways to the log, so neither is the only one
        self.assertEqual(pg.only_through(self.g, "SP-902", "service"), {})

    def test_needs_puts_first_what_the_others_rely_on(self):
        def relies_on(pattern, *others):
            return {**pattern, "content": {"preconditions": [{"kind": "building-block", "pattern": p} for p in others]}}
        a, b = relies_on(SHOP, "SP-902"), relies_on(SIGN_IN, "SP-901")
        self.assertEqual(pg.needs(pg.from_files([a, SIGN_IN], CONTROLS), "SP-901"), {"directly": ["SP-902"], "order": [["SP-902"], ["SP-901"]]})
        self.assertEqual(pg.needs(pg.from_files([a, b], CONTROLS), "SP-901"), {"directly": ["SP-902"], "order": [["SP-901", "SP-902"]]})
        self.assertEqual(pg.needs(self.g, "SP-901"), {"directly": [], "order": [["SP-901"]]})

    def test_shared_says_what_is_common_and_what_is_needed_together(self):
        answer = pg.shared(self.g, "SP-901", "SP-902")
        self.assertEqual(answer["controls"]["all"], ["IA-02"])
        self.assertEqual(len(answer["controls"]["together"]), 5)
        self.assertEqual(answer["roles"]["all"], ["role/administrator"])

    def test_weakest_puts_the_threat_with_the_fewest_other_controls_first(self):
        self.assertEqual([x["others"] for x in pg.weakest(self.g, "AC-02")], [1, 1])


class Library(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g = pg.build()

    def test_no_loose_ends(self):
        self.assertEqual(self.g.loose_ends(), [])

    def test_every_kind_of_link_is_in_use_and_explained(self):
        self.assertEqual({kind for _, kind, _ in self.g.links}, set(pg.LINKS))

    def test_every_pattern_has_a_short_answer_that_covers_its_threats(self):
        for p in self.g.of("pattern"):
            threats = [t for t in self.g.out(p["id"], "has") if self.g.nodes[t]["type"] == "threat"]
            chosen = set(pg.fewest(self.g, p["id"]))
            for t in threats:
                self.assertTrue(chosen & set(self.g.out(t, "names")), f"{t} has no control in {sorted(chosen)}")

    def test_the_administrators_reach_the_card_vault_only_through_the_gateway(self):
        self.assertIn("SP-026/vault", pg.only_through(self.g, "SP-026", "gateway")["SP-026/administrators"])

    def test_a_common_technique_reaches_a_law(self):
        answer = pg.reach(self.g, "T1078", "nis2")
        self.assertGreater(len(answer["patterns"]), 10)
        self.assertTrue(answer["clauses"])

    def test_uncovered_names_techniques_no_threat_has(self):
        known = {n["id"].split(".")[0] for n in self.g.of("technique")}
        self.assertFalse(set(pg.uncovered(self.g)) & known)

    def test_the_questions_still_to_answer(self):
        """Each of these waits for something the patterns don't record. When a change records it, answer
        the question in scripts/pattern_graph.py and move it out of this list."""
        for question, given in ((pg.fails, ["sign-in"]), (pg.without, ["SP-026", "SC-12"])):
            with self.assertRaises(pg.NotYet, msg=question.__name__):
                question(self.g, *given)


if __name__ == "__main__":
    unittest.main()
