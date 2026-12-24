"""The pattern rules, on made-up patterns: each rule finds its fault, and the list of open items only gets shorter."""

import copy
import datetime
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import check_patterns as rules  # noqa: E402

GOOD = {
    "id": "SP-900",
    "summary": "Protecting a thing from the first day to the last",
    "description": "Protects a thing.",
    "metadata": {"status": "active", "dateModified": "2026-01-10"},
    "content": {**{section: "Text." for section in rules.SECTIONS},
                "keyControlAreas": ["Access (AC-02, AC-03): who may enter.", "Audit (AU-2): what is recorded."]},
    "controls": [{"id": "AC-02", "name": "Account Management", "emphasis": "critical"},
                 {"id": "AC-03", "emphasis": "important"}, {"id": "AU-02", "emphasis": "standard"}],
    "controlFamilySummary": {"AC": 2, "AU": 1},
    "threats": [{"id": "T-ONE-001", "name": "A", "description": "How.", "mitigatedBy": ["AC-02", "AC-03"]},
                {"id": "T-ONE-002", "name": "B", "description": "How.", "mitigatedBy": ["AC-02", "AU-02"]}],
    "references": [{"title": f"R{n}", "url": "https://example.org/", "note": "Why."} for n in range(5)],
}


MODEL = {
    "zones": [{"id": "outside", "name": "Outside", "trust": "None"}, {"id": "inside", "name": "Inside", "trust": "Some", "protected": True}],
    "components": [{"id": "caller", "zone": "outside"}, {"id": "service", "zone": "inside"},
                   {"id": "owner", "zone": "inside", "answersFor": ["AC-02", "AC-03", "AU-02", "IA-02", "SC-08"]}],
    "map": ["caller service", ". owner"],
    "flows": [{"id": "call", "from": "caller", "to": "service", "controls": ["AC-02", "IA-02", "SC-08"]},
              {"id": "record", "from": "service", "to": "service", "controls": ["AU-02"]}],
}


def changed(**paths):
    pattern = copy.deepcopy(GOOD)
    pattern.update(paths)
    return pattern


class Rules(unittest.TestCase):
    def found(self, pattern, withdrawn=frozenset()):
        return rules.findings(pattern, set(withdrawn))

    def test_a_sound_pattern_has_no_findings(self):
        self.assertEqual(self.found(GOOD), {})

    def test_a_part_stands_inside_its_whole(self):
        caller, service, owner = MODEL["components"]

        def found(*components, **changes):
            model = {**MODEL, "components": [*components], **changes}
            problems = {"model-links": rules.link_problems(model), "model-map": rules.map_problems(model)}
            return {rule: items for rule, items in problems.items() if items}
        self.assertEqual(found(caller, service, owner, {"id": "cache", "zone": "inside", "partOf": "service"}), {})
        self.assertEqual(found(caller, {**service, "runsOn": "owner"}, owner), {})
        self.assertEqual(found(caller, service, owner, {"id": "cache", "zone": "inside", "partOf": "service"}, map=["caller service", "cache owner"])["model-map"], {"no component cache"})
        for wrong, says in (({"id": "x", "zone": "inside", "partOf": "gone"}, "x: no component gone"), ({"id": "x", "zone": "outside", "partOf": "service"}, "x is in another zone than service")):
            self.assertIn(says, found(caller, service, owner, wrong)["model-links"])
        self.assertIn("record: service is a part, so the step goes to owner", found(caller, {**service, "partOf": "owner"}, owner)["model-links"])
        self.assertIn("service and what it runs on each need a box", found(caller, {**service, "runsOn": "service"}, owner)["model-links"])

    def test_a_route_holds_when_every_path_goes_through_its_part(self):
        def model(*steps, routes=(("out", "in", "door"),)):
            return {"components": [{"id": i, "zone": z} for i, z in (("visitor", "out"), ("door", "edge"), ("app", "in"), ("helper", "team"))] + [{"id": "analyst", "zone": "team", "role": "security-operations"}],
                    "flows": [{"from": a, "to": b} for a, b in steps],
                    "routes": [dict(zip(("from", "to", "through"), r)) for r in routes]}
        through = [("visitor", "door"), ("door", "app")]
        name = "out to in through door"
        self.assertEqual(rules.route_problems(model(*through)), set())
        self.assertEqual(rules.route_problems(model(("visitor", "door"))), {f"{name}: no steps lead there"})
        self.assertEqual(rules.route_problems(model(*through, ("visitor", "app"))), {f"{name}: a path goes round it"})
        self.assertEqual(rules.route_problems(model(*through, ("visitor", "helper"), ("helper", "app"))), {f"{name}: a path goes round it"})
        # An analyst who reads a report and then acts has made a decision: no request passed through them
        self.assertEqual(rules.route_problems(model(*through, ("visitor", "analyst"), ("analyst", "app"))), set())
        self.assertEqual(rules.route_problems(model(*through, ("app", "visitor"))), {f"{name}: a step goes straight back"})
        for wrong in (("out", "in", "app"), ("out", "in", "nobody"), ("out", "nowhere", "door")):
            self.assertEqual(len(rules.route_problems(model(*through, routes=[wrong]))), 1, wrong)

    def test_the_shortcuts_found_in_december_2026_are_caught(self):
        for number, start, end in (("008", "visitor", "application"), ("008", "application", "browser"), ("026", "administrators", "payment-service"), ("061", "applications", "visitors")):
            pattern = next(p for p in rules.load_patterns().values() if p["id"] == f"SP-{number}")
            model = pattern["architecture"]
            self.assertEqual(rules.route_problems(model), set(), number)
            self.assertTrue(rules.route_problems({**model, "flows": model["flows"] + [{"from": start, "to": end}]}), number)

    def test_the_map_gives_every_part_one_place(self):
        def problems(*rows, **parts):
            return rules.map_problems({**MODEL, "map": rows, **parts})

        self.assertEqual(problems("caller service service", ". owner"), set())
        self.assertEqual(problems("caller service"), {"owner has no place"})
        self.assertEqual(problems("caller service gone", ". owner"), {"no component gone"})
        self.assertEqual(problems("caller service", "service owner"), {"service is in two places", "caller stands in inside"})
        self.assertEqual(problems("caller service . service", ". owner"), {"service is in two places"})
        self.assertEqual(problems("service caller", ". owner"), {"caller stands in inside"})
        self.assertEqual(problems(*MODEL["map"], zones=[{"id": "outside"}, {"id": "inside"}]), {"one zone is protected"})

    def test_a_model_is_checked_against_the_pattern(self):
        controls = [*GOOD["controls"], {"id": "IA-02", "emphasis": "standard"}, {"id": "SC-08", "emphasis": "standard"}]

        def found(**parts):
            pattern = changed(architecture={**MODEL, **parts}, controls=controls)
            return {rule: items for rule, items in self.found(pattern).items() if rule.startswith("model-")}

        call, record = MODEL["flows"]
        self.assertEqual(found(), {})
        self.assertEqual(found(flows=[{**call, "controls": ["AC-02", "SC-08"]}, record]), {"model-boundaries": {"call"}})
        self.assertEqual(found(flows=[{**call, "controls": ["AC-02", "IA-02"]}, record]), {"model-boundaries": {"call"}})
        self.assertEqual(found(flows=[{**call, "controls": ["IA-02", "SC-08"]}, record]), {"model-has-critical": {"AC-02"}})
        self.assertEqual(found(flows=[call, {**record, "controls": ["IR-04"]}]), {"model-links": {"record: IR-04 is not listed"}})
        self.assertEqual(found(flows=[call, {**record, "phase": "later"}]), {"model-links": {"record: no phase later"}})
        self.assertEqual(found(flows=[call, {**record, "to": "gone"}])["model-links"], {"record: no component gone"})
        self.assertEqual(found(components=[*MODEL["components"], {"id": "lost", "zone": "nowhere"}], map=[*MODEL["map"], "lost"]), {"model-links": {"lost: no zone nowhere"}})
        self.assertEqual(found(zones=[*MODEL["zones"], {"id": "empty"}]), {"model-links": {"nothing sits in empty"}})
        self.assertEqual(found(components=[*MODEL["components"], {"id": "call", "zone": "inside"}], map=["caller service call", ". owner"]), {"model-links": {"call is used twice"}})
        caller, service, owner = MODEL["components"]
        self.assertEqual(found(components=[caller, service, {**owner, "answersFor": ["AC-02", "AC-03", "AU-02", "IA-02"]}]),
                         {"model-owners": {"nobody answers for SC-08"}})
        self.assertEqual(found(components=[{**caller, "answersFor": ["AC-02"]}, service, owner]), {"model-owners": {"2 actors answer for AC-02"}})
        self.assertEqual(found(components=[{**caller, "answersFor": ["IR-04"]}, service, owner]), {"model-owners": {"IR-04 is not listed"}})
        self.assertEqual(found(flows=[{**call, "see": "SP-029", "note": "TLS 1.2+, SBOMs matched, AU-02 on"}, record]), {})
        self.assertEqual(found(flows=[{**call, "does": "Cut it off"}, record]), {"model-headings": {"call: Cut it off"}})
        for see in ("SP-900", "SP-004", "SP-998"):  # itself, one merged into another, one that isn't there
            self.assertEqual(found(flows=[{**call, "see": see}, record]), {"model-see": {f"call: {see}"}})
        self.assertEqual(found(flows=[{**call, "note": "Signed by the QZX"}, {**record, "test": "Ask WQY"}]),
                         {"model-abbreviations": {"QZX", "WQY"}})

    def test_each_rule_finds_its_fault(self):
        threat = GOOD["threats"][0]
        content = GOOD["content"]
        cases = {
            "sections": (changed(content={**content, "assumptions": ""}), {"assumptions"}),
            "controls-listed": (changed(controls=[], controlFamilySummary={}), {"none"}),
            "summary": (changed(summary="Protecting a thing."), {"19 characters"}),
            "critical-is-a-minority": (changed(controls=[{**c, "emphasis": "critical"} for c in GOOD["controls"]]), {"over half"}),
            "critical-has-threat": (changed(threats=[{**threat, "mitigatedBy": ["AC-03", "AU-02"]}]), {"AC-02"}),
            "control-has-threat": (changed(threats=[threat]), {"AU-02"}),
            "threat-id": (changed(threats=[threat, {**GOOD["threats"][1], "id": "T-ONE-001"}]), {"T-ONE-001"}),
            "threat-described": (changed(threats=[{k: v for k, v in threat.items() if k != "description"}, GOOD["threats"][1]]), {"T-ONE-001"}),
            "threat-has-two-controls": (changed(threats=[*GOOD["threats"], {**threat, "id": "T-ONE-003", "mitigatedBy": ["AC-02"]}]), {"T-ONE-003"}),
            "threat-controls-listed": (changed(threats=[*GOOD["threats"], {**threat, "id": "T-ONE-003", "mitigatedBy": ["AC-02", "IR-04"]}]), {"T-ONE-003 IR-04"}),
            "text-controls-listed": (changed(content={**content, "keyControlAreas": ["Response (IR-04)."]}), {"IR-04"}),
            "family-counts": (changed(controlFamilySummary={"AC": 3, "AU": 1}), {"AC"}),
            "references": (changed(references=[*GOOD["references"], {"title": "Old", "url": "http://example.org/", "note": "Why."}]), {"Old"}),
            "plain-text": (changed(description="<p>Protects a thing.</p>"), {"p"}),
            "british-spelling": (changed(description="How to organize it."), {"organize"}),
        }
        for rule, (pattern, items) in cases.items():
            with self.subTest(rule=rule):
                self.assertEqual(self.found(pattern).get(rule), items)
        self.assertEqual(self.found(GOOD, {"AU-02"}), {"controls-current": {"AU-02"}})
        elsewhere = {"controls-current", "model-links", "model-has-critical", "model-boundaries", "model-owners", "model-map", "model-routes", "model-headings", "model-see", "model-abbreviations"}
        self.assertEqual(set(cases) | elsewhere, set(rules.RULES), "every rule has a case here")


class OpenItems(unittest.TestCase):
    record = {"open": {"SP-900": {"control-has-threat": ["AU-02"]}}, "kept": {}}

    def test_a_listed_gap_passes_and_a_new_one_fails(self):
        self.assertEqual(rules.compare({"SP-900": {"control-has-threat": {"AU-02"}}}, self.record), ([], []))
        new, fixed = rules.compare({"SP-900": {"control-has-threat": {"AU-02", "AU-03"}}}, self.record)
        self.assertEqual((len(new), fixed), (1, []))
        self.assertIn("AU-03", new[0])
        self.assertNotIn("AU-02", new[0])

    def test_a_fixed_gap_has_to_come_off_the_list(self):
        new, fixed = rules.compare({"SP-900": {}}, self.record)
        self.assertEqual((new, len(fixed)), ([], 1))

    def test_a_kept_item_passes_and_an_unknown_rule_fails(self):
        kept = {"open": {}, "kept": {"SP-900": {"british-spelling": {"authorize": "an address"}}}}
        self.assertEqual(rules.compare({"SP-900": {"british-spelling": {"authorize"}}}, kept), ([], []))
        self.assertEqual(len(rules.compare({}, {"open": {"SP-900": {"no-such-rule": ["x"]}}})[1]), 1)

    def test_the_list_holds_no_pattern_that_does_not_exist(self):
        record = rules.read_record()
        self.assertLessEqual(set(record["open"]) | set(record["kept"]), set(rules.load_patterns()))


class Numbers(unittest.TestCase):
    def test_a_reserved_number_is_taken(self):
        self.assertEqual(rules.number_problems(["SP-001", "SP-900"], {"SP-901": "Aurelius"}), [])
        self.assertIn("Aurelius", rules.number_problems(["SP-900"], {"SP-900": "Aurelius"})[0])


class Dates(unittest.TestCase):
    today = datetime.date(2026, 3, 1)

    def problem(self, after, before=GOOD):
        return rules.date_problem(before, after, self.today)

    def test_a_change_needs_a_new_date(self):
        self.assertIn("still says", self.problem(changed(description="Protects two things.")))
        dated = changed(description="Protects two things.", metadata={"status": "active", "dateModified": "2026-02-28"})
        self.assertIsNone(self.problem(dated))
        self.assertIsNone(self.problem({**dated, "description": "Protects three."}, before=dated))

    def test_a_date_to_come_and_an_earlier_date_fail(self):
        for date in ("2026-03-05", "2025-12-01"):
            self.assertIsNotNone(self.problem(changed(description="New.", metadata={"status": "active", "dateModified": date})))

    def test_names_written_by_the_sync_need_no_new_date(self):
        renamed = copy.deepcopy(GOOD)
        renamed["controls"][0]["name"] = "Another Name"
        self.assertIsNone(self.problem(renamed))


if __name__ == "__main__":
    unittest.main()
