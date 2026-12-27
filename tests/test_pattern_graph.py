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
def ways(*sets):
    return [{"controls": s} for s in sets]


STOPS = {**SHOP, "threats": [threat("T-1", "AC-02", "IA-02", "SC-07", stoppedBy=ways(["AC-02", "IA-02"])),
                             threat("T-2", "IA-02", "SC-07", "SC-28", stoppedBy=ways(["SC-07"], ["IA-02", "SC-28"])), threat("T-3", "SC-28", "SC-07", stoppedBy=[])]}


def with_parts(pattern, **more):
    """The pattern with fields added to the parts named."""
    model = pattern["architecture"]
    return {**pattern, "architecture": {**model, "components": [{**c, **more.get(c["id"], {})} for c in model["components"]]}}


class MadeUp(unittest.TestCase):
    def setUp(self):
        self.g = pg.from_files([SHOP, SIGN_IN], CONTROLS)

    def test_every_link_joins_two_things_the_graph_has(self):
        self.assertEqual(self.g.loose_ends(), [])
        self.assertLessEqual({kind for _, kind, _ in self.g.links}, set(pg.LINKS))

    def test_gaps_count_the_frameworks_and_the_patterns(self):
        # IA-02 is in both patterns, and no framework asks for SC-28 or AU-06
        self.assertEqual([(x["control"], x["frameworks"], x["clauses"], x["patterns"]) for x in pg.gaps(self.g, "1")],
                         [("AC-02", 1, 2, ["SP-901"]), ("SC-07", 1, 1, ["SP-901"])])
        self.assertEqual([x["control"] for x in pg.gaps(self.g)], ["IA-02", "AC-02", "SC-07"])
        self.assertEqual(pg.gaps(self.g, "0"), [])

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

    def test_shared_says_what_is_common_and_what_is_needed_together(self):
        answer = pg.shared(self.g, "SP-901", "SP-902")
        self.assertEqual(answer["controls"]["all"], ["IA-02"])
        self.assertEqual(len(answer["controls"]["together"]), 5)
        self.assertEqual(answer["roles"]["all"], ["role/administrator"])

    def test_without_counts_a_threat_only_when_no_other_way_is_left(self):
        g = pg.from_files([STOPS, SIGN_IN], CONTROLS)
        self.assertEqual(pg.without(g, "SP-901", "AC-02"), ["SP-901/T-1"])
        # SC-07 stops T-2 alone, and so do IA-02 and SC-28 together: T-2 can do without any one of them
        self.assertEqual(pg.without(g, "SP-901", "SC-07"), [])
        self.assertEqual(pg.without(g, "SP-901", "IA-02"), ["SP-901/T-1"])

    def test_enough_takes_whole_sets(self):
        # One control acts against T-1 and T-2, and it takes three to stop both
        g = pg.from_files([STOPS, SIGN_IN], CONTROLS)
        self.assertEqual(pg.enough(g, "SP-901"), {"controls": ["AC-02", "IA-02", "SC-07"], "stops": ["SP-901/T-1", "SP-901/T-2"], "stopped_by_none": ["SP-901/T-3"]})

    def test_fails_takes_the_whole_down_with_its_piece(self):
        types = {"firewall": {"name": "Firewall", "means": "", "covered_by": "SP-902"}, "log": {"name": "Log", "means": ""}}
        shop = with_parts(SHOP, firewall={"type": "firewall"})
        g = pg.from_files([shop, with_parts(SIGN_IN, log={"type": "log"})], CONTROLS, types)
        self.assertEqual(g.loose_ends(), [])
        answer = pg.fails(g, "firewall")
        self.assertEqual(answer["patterns"], {"SP-901": {"parts": ["SP-901/firewall", "SP-901/gateway"], "steps": ["SP-901/step/enter", "SP-901/step/run"], "controls": ["AC-02", "IA-02"]}})
        self.assertEqual(answer["not_recorded"], 0)
        # Steps a and b still carry IA-02 when the log is out
        self.assertEqual(pg.fails(g, "log")["patterns"]["SP-902"]["controls"], ["AU-06"])
        self.assertRaises(ValueError, pg.fails, g, "sundial")

    def test_two_parts_of_their_own_have_nothing_in_common(self):
        g = pg.from_files([with_parts(SHOP, firewall={"type": "own"}), with_parts(SIGN_IN, log={"type": "log"})], CONTROLS, {"log": {"name": "Log", "means": ""}})
        self.assertEqual(g.loose_ends(), [])
        self.assertRaises(ValueError, pg.fails, g, "own")
        self.assertEqual(pg.fails(g, "log")["not_recorded"], 0)

    def test_fails_takes_down_what_runs_on_the_part(self):
        # The store runs on the shop
        g = pg.from_files([with_parts(SHOP, shop={"type": "app"}), SIGN_IN], CONTROLS, {"app": {"name": "App", "means": ""}})
        self.assertEqual(pg.fails(g, "app")["patterns"]["SP-901"]["parts"], ["SP-901/shop", "SP-901/store"])

    def test_needs_puts_first_what_the_others_rely_on(self):
        def relies_on(pattern, *others):
            return {**pattern, "content": {"preconditions": [{"kind": "building-block", "pattern": p} for p in others]}}
        a, b = relies_on(SHOP, "SP-902"), relies_on(SIGN_IN, "SP-901")
        self.assertEqual(pg.needs(pg.from_files([a, SIGN_IN], CONTROLS), "SP-901"), {"directly": ["SP-902"], "order": [["SP-902"], ["SP-901"]]})
        self.assertEqual(pg.needs(pg.from_files([a, b], CONTROLS), "SP-901"), {"directly": ["SP-902"], "order": [["SP-901", "SP-902"]]})
        self.assertEqual(pg.needs(self.g, "SP-901"), {"directly": [], "order": [["SP-901"]]})

    def test_a_pattern_that_lacks_the_fact_says_so(self):
        for question, given in ((pg.without, ["AC-02"]), (pg.enough, [])):
            with self.assertRaises(pg.NotYet, msg=question.__name__):
                question(self.g, "SP-901", *given)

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

    def test_gaps_are_asked_for_and_seldom_used(self):
        for gap in pg.gaps(self.g, "1"):
            self.assertLessEqual(len(gap["patterns"]), 1)
            self.assertEqual({self.g.nodes[p]["type"] for p in gap["patterns"]} - {"pattern"}, set())
            self.assertTrue(gap["clauses"])
            self.assertFalse(self.g.nodes[gap["control"]]["withdrawn"])

    def test_a_pattern_of_a_later_format_answers_every_question(self):
        later = sorted({self.g.nodes[t]["pattern"] for t in self.g.nodes if "ways" in self.g.nodes[t]})
        self.assertTrue(later)
        for p in later:
            threats = [t for t in self.g.out(p, "has") if self.g.nodes[t]["type"] == "threat"]
            answer = pg.enough(self.g, p)
            self.assertEqual(len(answer["stops"]) + len(answer["stopped_by_none"]), len(threats))
            for t in answer["stops"]:
                self.assertTrue(any(set(self.g.out(w, "takes")) <= set(answer["controls"]) for w in self.g.out(t, "stopped-by")), t)

    def test_a_type_of_part_is_one_that_two_patterns_share(self):
        for t in self.g.of("part-type"):
            patterns = {self.g.nodes[part]["pattern"] for part in self.g.back(t["id"], "typed")}
            self.assertGreater(len(patterns), 1, f"{t['id']} is a type of {patterns or 'no pattern'}: give those parts the type own")
            self.assertTrue(t["means"].endswith("."), t["id"])


if __name__ == "__main__":
    unittest.main()
