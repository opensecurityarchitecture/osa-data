"""The pattern rules, on made-up patterns: each rule finds its fault, and the list of open items only gets shorter."""

import copy
import contextlib
import datetime
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import check_patterns as rules  # noqa: E402
import pattern_tools as tools  # noqa: E402

GOOD = {
    "id": "SP-900",
    "summary": "Protecting a thing from the first day to the last",
    "description": "Protects a thing.",
    "metadata": {"status": "active", "dateModified": "2026-01-10"},
    "content": {**{section: "Text." for section in rules.SECTIONS},
                "keyControlAreas": ["Access (AC-02, AC-03): who may enter.", "Audit (AU-2): what is recorded."],
                "tradeOffs": [{"choice": f"Choose {n}", "gain": "This.", "cost": "That.", "advice": "Do."} for n in range(3)]},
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


# The rules on the form the library took in December 2026
FORM = {"area", "size", "length", "control-fields", "text-names-controls", "threat-status", "threat-catalogued", "related-boundaries", "patterns-in-use",
        "plain-words", "sentence-length", "addresses", "dates", "authors", "model", "model-tests", "model-parts", "model-icons", "model-tile"}


def changed(**paths):
    pattern = copy.deepcopy(GOOD)
    pattern.update(paths)
    return pattern


class Rules(unittest.TestCase):
    def found(self, pattern, withdrawn=frozenset()):
        """What the rules on agreement find. GOOD is too small for the rules on form, which class Form tests."""
        return {rule: items for rule, items in rules.findings(pattern, set(withdrawn)).items() if rule not in FORM}

    def test_a_sound_pattern_has_no_findings(self):
        self.assertEqual(self.found(GOOD), {})

    def test_the_fields_of_format_1_1(self):
        """What joins a pattern to the others: the type of each part, and what stops each threat."""
        one, two = GOOD["threats"]
        stops = {"formatVersion": "1.1", "threats": [{**one, "stoppedBy": [{"controls": ["AC-02", "AC-03"]}]}, {**two, "stoppedBy": []}]}

        def found(**fields):
            return {rule: items for rule, items in rules.graph_findings(changed(**fields)).items() if items}
        self.assertEqual(found(**stops), {})
        self.assertEqual(found(threats=stops["threats"]), {"format": {"1.1"}})
        self.assertEqual(found(formatVersion="1.1", threats=[stops["threats"][0], two]), {"threat-stops": {"T-ONE-002 does not say"}})
        self.assertEqual(found(formatVersion="1.1", threats=[one, two]), {"threat-stops": {"T-ONE-001 does not say", "T-ONE-002 does not say"}})
        self.assertEqual(found(formatVersion="1.1", threats=[stops["threats"][0], {**two, "stoppedBy": [{"controls": ["AC-03"]}]}]), {"threat-stops": {"T-ONE-002: AC-03 is not in mitigatedBy"}})
        for ways in ([["AC-02"], ["AC-02", "AC-03"]], [["AC-02"], ["AC-02"]]):
            self.assertEqual(found(formatVersion="1.1", threats=[{**one, "stoppedBy": [{"controls": way} for way in ways]}, stops["threats"][1]]), {"threat-stops": {"T-ONE-001: one set holds another"}})
        self.assertEqual(found(formatVersion="1.1", threats=[stops["threats"][0], {**stops["threats"][1], "status": "mitigated"}]), {"threat-stops": {"T-ONE-002: mitigated, and nothing stops it"}})

    def test_every_part_has_a_type_once_one_has(self):
        def found(*components):
            return rules.graph_findings(changed(formatVersion="1.1", architecture={"components": [*components]}))["part-types"]
        person, store, app = {"id": "owner", "role": "administrator"}, {"id": "logs", "type": "log-store"}, {"id": "app"}
        self.assertEqual(found(person, app), set())
        self.assertEqual(found(person, store, app), {"app has no type"})
        self.assertEqual(found(store, {"id": "x", "type": "sundial"}), {"sundial"})
        self.assertEqual(found(store, {"id": "x", "type": "own"}), set())
        # A box that only holds other parts takes its meaning from them
        self.assertEqual(found(person, app, {**store, "partOf": "app"}), set())

    def test_a_person_stands_in_a_place_and_not_among_systems(self):
        def found(name):
            tester = {"id": "tester", "role": "penetration-tester", "zone": "inside"}
            return rules.people_among_systems({"zones": [{"id": "inside", "name": name}], "components": [tester, {"id": "gateway", "zone": "inside"}]})
        self.assertEqual(found("Supporting systems"), {"tester stands in Supporting systems"})
        self.assertEqual(found("Safety system"), {"tester stands in Safety system"})
        self.assertEqual(found("User zone"), set())

    def test_a_threat_id_belongs_to_one_pattern(self):
        one, two = {"threats": [{"id": "T-ONE-001"}, {"id": "T-ONE-002"}]}, {"threats": [{"id": "T-ONE-002"}]}
        self.assertEqual(rules.shared_threats({"SP-901": one}), [])
        self.assertEqual(rules.shared_threats({"SP-901": one, "SP-902": two}), ["SP-901, SP-902: all use T-ONE-002. Give each pattern letters of its own"])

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

    def test_a_threat_strikes_something_the_model_has(self):
        def problems(first, **second):
            other = {"id": "T-ONE-002", "at": "call", "steps": ["record"], "mitigatedBy": ["AU-02"], **second}
            return rules.threat_problems({"architecture": MODEL, "threats": [{"id": "T-ONE-001", "mitigatedBy": ["AC-02", "AU-02"], **first}, other]})

        self.assertEqual(rules.threat_problems({"architecture": MODEL, "threats": GOOD["threats"]}), set())
        self.assertEqual(problems({"at": "service", "steps": ["call", "record"]}), set())
        self.assertEqual(problems({"at": "inside", "steps": ["call"]}), set())
        self.assertEqual(problems({}), {"T-ONE-001: strikes no place", "T-ONE-001: no step against it"})
        self.assertEqual(problems({"at": "gone", "steps": ["call", "lost"]}), {"T-ONE-001: strikes gone", "T-ONE-001: no step lost"})
        self.assertEqual(problems({"at": "service", "steps": ["record", "call"]}), {"T-ONE-001: its steps are out of order"})
        self.assertEqual(problems({"at": "service", "steps": ["call"]}, steps=["call"]), {"T-ONE-002: call has none of its controls"})

    def test_a_part_fits_the_box_it_is_drawn_in(self):
        def problems(name, *rows):
            return rules.map_problems({**MODEL, "map": rows, "components": [*MODEL["components"], {"id": "cache", "name": name, "zone": "inside", "partOf": "service"}]})

        self.assertEqual(problems("Cache", "caller service", ". owner"), set())
        self.assertEqual([p.split(":")[0] for p in problems("Partner accounts", "caller service", ". owner")], ["cache is too wide for the box of service"])
        self.assertEqual(problems("Partner accounts", "caller service service", ". owner"), set())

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
        # One person asking another in the next zone is no connection to prove or encrypt
        self.assertEqual(found(components=[{**MODEL["components"][0], "role": "employee"}, {**MODEL["components"][1], "role": "manager"}, MODEL["components"][2]],
                               flows=[{**call, "controls": ["AC-02"]}, record]), {})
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
        for heading in ("Cut it off", "The single route"):
            self.assertEqual(found(flows=[{**call, "does": heading}, record]), {"model-headings": {f"call: {heading}"}})
        for see in ("SP-900", "SP-004", "SP-998"):  # itself, one merged into another, one that isn't there
            self.assertEqual(found(flows=[{**call, "see": see}, record]), {"model-see": {f"call: {see}"}})
        self.assertEqual(found(flows=[{**call, "note": "Signed by the QZX"}, {**record, "test": "Ask WQY"}]),
                         {"model-abbreviations": {"QZX", "WQY"}})

    def test_a_link_goes_to_a_reference_from_text_the_site_links(self):
        source = GOOD["references"][0]["url"]
        text = f"In 2024 [the defense centre reported]({source}) an attack."

        def found(**paths):
            return self.found(changed(**paths)).get("links")

        self.assertIsNone(found(content={**GOOD["content"], "assumptions": text.replace("defense", "defence")}))
        self.assertIsNone(found(examples={"Developing Areas": [text.replace("defense", "defence")]}))
        self.assertEqual(found(threats=[{**GOOD["threats"][0], "description": text}, GOOD["threats"][1]]), {source})
        # The words of a link are read like any others, and its address isn't
        self.assertEqual(self.found(changed(content={**GOOD["content"], "assumptions": text})).get("british-spelling"), {"defense"})

    def test_each_rule_finds_its_fault(self):
        threat = GOOD["threats"][0]
        content = GOOD["content"]
        cases = {
            "sections": (changed(content={**content, "assumptions": ""}), {"assumptions"}),
            "trade-offs": (changed(content={**content, "tradeOffs": [*content["tradeOffs"][:1], {**content["tradeOffs"][1], "choice": "Stop."}]}), {"2 decisions", "Stop."}),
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
            "links": (changed(content={**content, "assumptions": "See [the report](https://example.com/)."}), {"https://example.com/"}),
            "british-spelling": (changed(description="How to organize it."), {"organize"}),
        }
        for rule, (pattern, items) in cases.items():
            with self.subTest(rule=rule):
                self.assertEqual(self.found(pattern).get(rule), items)
        self.assertEqual(self.found(GOOD, {"AU-02"}), {"controls-current": {"AU-02"}})
        elsewhere = {"controls-current", "model-links", "model-has-critical", "model-boundaries", "model-owners", "model-people", "model-map", "model-threats", "model-routes", "model-headings", "model-see", "model-abbreviations",
                     "format", "threat-stops", "part-types"}
        self.assertEqual(set(cases) | elsewhere | FORM, set(rules.RULES), "every rule has a case here or in class Form")


class Form(unittest.TestCase):
    """A real pattern, broken one way at a time. Until 24 December 2026 most of these faults passed."""

    def setUp(self):
        self.pattern = copy.deepcopy(rules.load_patterns()["SP-056"])
        self.model = self.pattern["architecture"]
        self.sound = self.found()

    def found(self):
        return {rule: items for rule, items in rules.findings(self.pattern, rules.withdrawn_controls()).items() if rule in FORM}

    def expect(self, rule, *items):
        self.assertEqual(self.found().get(rule, set()) - self.sound.get(rule, set()), set(items))

    def test_the_pattern_is_sound_as_it_stands(self):
        accepted = rules.read_record()["kept"].get("SP-056", {})
        self.assertEqual(self.sound, {rule: set(items) for rule, items in accepted.items() if rule in FORM})

    def test_no_model(self):
        del self.pattern["architecture"]
        self.expect("model", "none")

    def test_a_step_without_a_test_or_with_one_that_expects_nothing(self):
        first, second = self.model["flows"][:2]
        del first["test"]
        second["test"] = "Try the step and see."
        self.expect("model-tests", first["id"], second["id"])

    def test_an_icon_the_website_does_not_have(self):
        self.model["flows"][0]["icon"] = "osa_unicorn"
        self.model["zones"][0]["icon"] = "osa_dragon"
        self.expect("model-icons", "osa_unicorn", "osa_dragon")

    def test_a_part_with_nothing_to_do(self):
        self.model["components"].append({"id": "spare", "zone": self.model["zones"][0]["id"]})
        self.expect("model-parts", "spare")

    def test_too_few_steps_with_a_critical_control(self):
        critical = {c["id"] for c in self.pattern["controls"] if c["emphasis"] == "critical"}
        for flow in self.model["flows"][3:]:
            flow["controls"] = [c for c in flow["controls"] if c not in critical]
        self.expect("model-tile", "fewer than four")

    def test_size(self):
        self.model["flows"] = self.model["flows"][:7]
        self.pattern["threats"] = self.pattern["threats"][:9]
        self.expect("size", "steps: 7, and the limits are 8 and 16", "threats: 9, and the limits are 10 and 22")

    def test_length_and_sentences(self):
        self.pattern["content"]["assumptions"] = "The vault " + "and the backup server " * 28 + "work."
        self.expect("length", "assumptions: 115, and the limits are 30 and 110")
        self.expect("sentence-length", "115 words: The vault and the backup server and the ...")

    def test_controls(self):
        first, second = self.pattern["controls"][:2]
        del first["tier"], first["functions"]
        self.expect("control-fields", f"{first['id']} tier", f"{first['id']} functions")
        areas = self.pattern["content"]["keyControlAreas"]
        self.pattern["content"]["keyControlAreas"] = [area.replace(second["id"], "") for area in areas]
        self.expect("text-names-controls", second["id"])

    def test_a_threat_with_a_number_the_catalogue_lacks(self):
        first, *others = self.pattern["threats"]
        for threat in self.pattern["threats"]:
            threat["catalogueId"] = "TH-SE-01"
        others[0]["catalogueId"] = "TH-250"   # a number of version 0.1, without its family
        del others[1]["catalogueId"]
        self.expect("threat-catalogued", f"{others[0]['id']} TH-250", f"{others[1]['id']} names none")

    def test_a_threat_without_a_status(self):
        del self.pattern["threats"][0]["status"]
        self.expect("threat-status", self.pattern["threats"][0]["id"])

    def test_related_patterns(self):
        first = self.pattern["relatedPatterns"][0]
        del self.pattern["relatedPatternBoundaries"][first]
        self.pattern["relatedPatternBoundaries"]["SP-001"] = "A pattern that is not in the list."
        self.pattern["legend"] += " See SP-004."
        self.expect("related-boundaries", first, "SP-001")
        self.expect("patterns-in-use", "SP-004")

    def test_words(self):
        self.pattern["legend"] += " A robust vault \u2014 and not just that."
        self.expect("plain-words", "robust", "\u2014", "not just")

    def test_addresses_dates_area_and_authors(self):
        about = self.pattern["metadata"]
        self.pattern["diagram"]["svg"] = "/images/sp-056.svg"
        about.update(datePublished="December", classification="Infrastructure", authors=["Claude"])
        self.expect("addresses", "/images/sp-056.svg")
        self.expect("dates", f"December and {about['dateModified']}")
        self.expect("area", "Infrastructure")
        self.expect("authors", "Claude")
        about.update(datePublished="2026-01-05", dateModified="2026-01-06", release="25.12")
        self.expect("dates", "release 25.12, changed 2026-01-06")


class Status(unittest.TestCase):
    @staticmethod
    def pattern(status, *reviewers):
        return {"metadata": {"status": status, "authors": ["Vitruvius", "Spinoza"], "reviewers": list(reviewers)}}

    def test_a_new_pattern_is_a_draft(self):
        self.assertIsNone(rules.status_problem(None, self.pattern("draft")))
        self.assertIn("a new pattern is a draft", rules.status_problem(None, self.pattern("active", "Aurelius")))

    def test_leaving_draft_takes_a_reviewer_besides_the_authors(self):
        draft = self.pattern("draft")
        self.assertIsNone(rules.status_problem(draft, self.pattern("active", "Aurelius")))
        for reviewers in ((), ("Spinoza",)):
            self.assertIn("leaves draft", rules.status_problem(draft, self.pattern("active", *reviewers)))

    def test_a_pattern_that_was_never_a_draft_is_left_alone(self):
        self.assertIsNone(rules.status_problem(self.pattern("active"), self.pattern("published")))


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
        entry = {"by": "Aurelius", "title": "A Thing", "summary": GOOD["summary"], "area": rules.AREAS[0]}
        self.assertEqual(rules.number_problems(["SP-001", "SP-900"], {"SP-901": entry}), [])
        self.assertIn("Aurelius reserved", rules.number_problems(["SP-900"], {"SP-900": entry})[0])
        for wrong in ({"by": "Claude"}, {"title": ""}, {"summary": "Short."}, {"area": "Elsewhere"}):
            self.assertIn("its entry", rules.number_problems([], {"SP-901": {**entry, **wrong}})[0])

    def test_the_manifest_counts_every_pattern_file(self):
        manifest = json.loads((rules.PATTERNS / "_manifest.json").read_text())
        self.assertEqual(manifest["total_patterns"], len(list(rules.PATTERNS.glob("SP-*.json"))))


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

    def test_fields_that_only_a_program_reads_need_no_new_date(self):
        model = {"components": [{"id": "logs", "name": "Logs"}]}
        before = changed(architecture=model)
        after = changed(formatVersion="1.1", architecture={"components": [{"id": "logs", "name": "Logs", "type": "log-store"}]},
                        threats=[{**t, "stoppedBy": []} for t in GOOD["threats"]])
        self.assertIsNone(self.problem(after, before))
        after["architecture"]["components"][0]["name"] = "Log store"
        self.assertIsNotNone(self.problem(after, before))


class NewPattern(unittest.TestCase):
    """The empty pattern that pattern_tools.py writes."""

    def write(self, *words):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(rules, "PATTERNS", Path(folder)), contextlib.redirect_stdout(io.StringIO()):
            (Path(folder) / "_reserved.json").write_text('{"numbers": {"SP-902": {}}}', encoding="utf-8")
            (Path(folder) / "SP-903-taken.json").write_text("{}", encoding="utf-8")
            tools.new(*words)
            return json.loads((Path(folder) / "SP-901-managed-file-transfer.json").read_text(encoding="utf-8"))

    def test_it_has_every_field_the_patterns_have(self):
        empty = self.write("SP-901", "Managed File Transfer")
        self.assertEqual(empty["diagram"]["svg"], "/images/drawn/sp-901-managed-file-transfer.svg")
        for pattern in rules.load_patterns().values():
            if pattern["metadata"]["status"] == "draft":
                self.assertEqual(set(pattern) - set(empty), set())
                self.assertEqual(set(pattern["architecture"]) - set(empty["architecture"]), set())

    def test_a_number_in_use_or_reserved_is_refused(self):
        for words in (("SP-902", "Taken"), ("SP-903", "Taken"), ("SP-9", "Short"), ("SP-904", "!")):
            with self.assertRaises(SystemExit):
                self.write(*words)


if __name__ == "__main__":
    unittest.main()
