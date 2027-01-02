#!/usr/bin/env python3
"""
Check every pattern against the rules a pattern has to meet.

The schema checks a pattern's fields. This checks two things more. Its parts
agree: a threat names controls the pattern lists, a critical control has a
threat behind it, the text names the controls in the list. And it has the form
the library took in December 2026: a model with a test for every step, the
lengths readers are used to, plain words, and a place in the Capability
Landscape. The new-pattern skill says how to write one.

Older patterns do not meet every rule yet. scripts/pattern_open_items.json
lists each gap, and the list only gets shorter:

- a gap that is not on the list fails,
- a gap on the list that has been fixed fails too, until it comes off the list
  (python3 scripts/check_patterns.py --prune).

A finding that is right as it stands, such as a word in the name of a standard,
goes under "kept" in the same file, with the reason.

With --base <commit> it also compares each pattern with that commit, and fails
when what a reader sees has changed and dateModified has not, when a new pattern
is not a draft, or when a pattern leaves draft with no reviewer besides its
authors. CI passes the commit the pull request starts from.

Run it alone (python3 scripts/check_patterns.py) or through validate_json.py.
It needs the standard library only.
"""

import collections
import datetime
import functools
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
PATTERNS = ROOT / "data" / "patterns"
CONTROLS = ROOT / "data" / "controls"
OPEN_ITEMS = Path(__file__).parent / "pattern_open_items.json"
RESERVED = PATTERNS / "_reserved.json"
ABBREVIATIONS = ROOT / "data" / "abbreviations.json"
ICONS = ROOT / "data" / "icons.json"
PART_TYPES = ROOT / "data" / "part-types.json"
CATALOGUE = ROOT / "data" / "threat-catalogue.json"
OWN = "own"

# SP-000 is the style guide and SP-999 tests the page's rendering. Nobody applies a deprecated pattern
SKIP_IDS = {"SP-000", "SP-999"}
SKIP_STATUS = {"deprecated", "reserved"}

CONTROL_ID = re.compile(r"\b(AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR)-(\d{1,2})(?!\d)")
THREAT_ID = re.compile(r"T-[A-Z0-9]+-\d{3}")
LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]*)\)")
HTML = re.compile(r"</?(?:p|h[1-6]|ul|ol|li|a|b|i|strong|em|br|div|span|table|dl|dt|dd|code)\b[^>]*>")
# The site is written in British English
AMERICAN = re.compile(r"\b(?:organiz|prioritiz|authoriz|centraliz|minimiz|recogniz|utiliz|behavior|defense)\w*", re.I)
# TLS, FIDO2, SBOMs, mTLS: a word with two capitals side by side. ID is a word of its own
ABBREVIATION = re.compile(r"\b(?!IDs?\b)[A-Za-z]*[A-Z]{2,}[A-Za-z0-9]*\b")
VAGUE = re.compile(r"\b(?:it|its|them|they|this|these|those)\b", re.I)
SECTIONS = ("description", "keyControlAreas", "assumptions", "typicalChallenges",
            "indications", "contraIndications", "threatResistance")

# The areas of the Capability Landscape on the patterns page. A pattern's metadata.classification names
# one, and that gives it its place there. The website's src/lib/capability-areas.mjs has the same names
AREAS = (
    "Governance, Risk & Compliance", "Human & Organisational Security", "Supply Chain & Third-Party Risk",
    "Identity & Access Management", "Device & Endpoint Trust", "Network & Infrastructure Security",
    "Application & API Security", "Data & Information Protection", "Cloud & Platform Security",
    "AI & Agentic Security", "Threat Detection & Security Operations", "Incident Response & Resilience",
)
FOUNDERS = {"Aurelius", "Vinylwasp", "Spinoza", "Vitruvius"}

# How much a pattern holds, from the 56 there were in December 2026: fewest and most. Threats went up to 18 until January 2027,
# when those that joined two events were split
SIZES = {"controls": (25, 50), "threats": (10, 22), "references": (8, 20), "zones": (3, 5), "steps": (8, 16), "actors": (4, 10)}
WORDS = {"description": (230, 450), "keyControlAreas": (700, 1450), "assumptions": (30, 110), "typicalChallenges": (50, 140),
         "indications": (30, 100), "contraIndications": (30, 120), "threatResistance": (50, 130)}
LONGEST_SENTENCE = 45
# Words and marks that OSA's texts leave out (website CLAUDE.md, "Words on the page")
UNWANTED = re.compile(
    r"[\u2013\u2014]| -- |\b(?:honestly|crown jewels?|leverag\w*|robust\w*|seamless\w*|holistic\w*|crucial\w*|delv(?:e|es|ing)|"
    r"game.chang\w*|silver bullet|weakest link|cornerstone|paramount|ever-evolving|empower\w*|not just|not only|"
    r"more than just|cutting.edge|state.of.the.art|best.in.class|utili[sz]\w*)\b", re.I)

# What each rule asks for, in the words a failed check prints
RULES = {
    "summary": "one line says what the pattern covers, in the terms an architect searches for: 30 to 80 characters, no full stop",
    "sections": "every section of the text is filled in",
    "trade-offs": "the pattern leaves its reader three or four decisions in content.tradeOffs, each an action without a full stop, with whole sentences beside it, and no other pattern has the same one",
    "controls-listed": "the pattern lists controls",
    "controls-current": "every control is one NIST still publishes",
    "critical-is-a-minority": "at most half the controls are critical",
    "critical-has-threat": "every critical control mitigates a threat",
    "control-has-threat": "every control mitigates a threat",
    "threat-id": "every threat has an id of its own in the whole library, in the form T-XXX-001",
    "threat-described": "every threat has a description",
    "threat-has-two-controls": "every threat has at least two controls",
    "threat-controls-listed": "a threat names controls the pattern lists",
    "text-controls-listed": "the key control areas name controls the pattern lists",
    "family-counts": "controlFamilySummary matches the control list",
    "references": "at least five references, each with a title, an https address and a note",
    "plain-text": "the text holds no HTML",
    "links": "a link in the text, [words](https://address), stands in `content` or in Developing Areas, and its address is one of the pattern's references",
    "british-spelling": "the text is in British English",
    "area": "metadata.classification names one of the twelve areas of the Capability Landscape (AREAS in check_patterns.py)",
    "size": "a pattern has the size its readers are used to (SIZES in check_patterns.py)",
    "length": "each section has the length its readers are used to (WORDS in check_patterns.py)",
    "control-fields": "every control says what it does (functions), who starts with it (tier) and what it takes (effort)",
    "text-names-controls": "every control is named in a key control area",
    "threat-catalogued": "where one threat names its entry in OSA's Threat Catalogue (catalogueId), they all do, and the catalogue has each of them",
    "threat-status": "every threat says whether the pattern stops it (status)",
    "related-boundaries": "relatedPatternBoundaries says for each related pattern, and for no other, where the hand-over is",
    "format": "a pattern that uses a field of a later format says so in formatVersion (docs/pattern-format.md)",
    "threat-stops": "from format 1.1 on, every threat says what stops it (stoppedBy): each set takes its controls from mitigatedBy, none holds another, and a mitigated threat has at least one",
    "part-types": "where one part names its type, they all do, unless a part's own pieces have types; and every type is in data/part-types.json, or `own` for a part no other pattern has",
    "patterns-in-use": "the pattern names no archived pattern",
    "plain-words": "the text leaves out dashes and the words OSA avoids",
    "sentence-length": f"no sentence has more than {LONGEST_SENTENCE} words",
    "addresses": "the page is at /patterns/ and the drawing under /images/drawn/",
    "dates": "datePublished and dateModified are days, in that order, and release is the month of the second",
    "authors": "an author is a founder, by alias",
    "model": "the pattern has a model, from which the website draws its pictures",
    "model-tests": "every step has a test, and the test says what to expect",
    "model-parts": "every part does something: it takes part in a step, answers for a control, or is or carries another part",
    "model-icons": "every icon is one the website has (data/icons.json)",
    "model-tile": "at least four steps carry a critical control, for the four on the pattern's tile",
    "model-links": "the model's steps join components it has, in zones it has, and name controls the pattern lists",
    "model-has-critical": "every critical control acts at a step of the model",
    "model-boundaries": "a step between two zones, unless it is from one person to another, names a control that proves who is calling and one that encrypts the link",
    "model-owners": "every control has one actor in the model who answers for it",
    "model-people": "a zone that holds a person is named for a place or a group, such as User zone, and not for systems or tools",
    "model-map": "the map gives every part one place, keeps each zone in a block of its own, has room for a part inside another's box, and one zone is the protected one",
    "model-threats": "where one threat says what it strikes (at) and the steps against it (steps), they all do, with ids the model has, and each step carries one of the threat's controls",
    "model-routes": "each route the pattern names holds: every path of steps between its two places goes through the part it names",
    "model-headings": "a step's heading names the action and what it acts on, with no 'it' or 'them', and no 'the' or 'a' to begin",
    "model-see": "a step points to a pattern that is in use, other than its own",
    "model-abbreviations": "every abbreviation in the model's technical lines is spelled out in data/abbreviations.json",
}

# A step that crosses from one zone to another needs one of each
PROVES_WHO = {"IA-02", "IA-03", "IA-08", "IA-09"}
ENCRYPTS = {"SC-08", "SC-13"}


def texts(value):
    """Every string inside a value, with a link's words and without its address."""
    if isinstance(value, str):
        yield LINK.sub(r"\1", value)
    elif isinstance(value, dict):
        for item in value.values():
            yield from texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from texts(item)


def is_summary(line: str) -> bool:
    return 30 <= len(line) <= 80 and not line.endswith(".")


def controls_in(value) -> set:
    return {f"{family}-{int(number):02d}" for text in texts(value) for family, number in CONTROL_ID.findall(text)}


def withdrawn_controls() -> set:
    found = set()
    for path in CONTROLS.glob("[A-Z]*.json"):
        control = json.loads(path.read_text(encoding="utf-8"))
        if control.get("withdrawn"):
            found.add(control["id"])
    return found


@functools.cache
def spelled_out() -> frozenset:
    return frozenset(json.loads(ABBREVIATIONS.read_text(encoding="utf-8"))["terms"])


@functools.cache
def icons() -> frozenset:
    return frozenset(json.loads(ICONS.read_text(encoding="utf-8"))["icons"])


@functools.cache
def part_types() -> frozenset:
    """The types in data/part-types.json, and `own` for a part that no other pattern has."""
    return frozenset(json.loads(PART_TYPES.read_text(encoding="utf-8"))["types"]) | {OWN}


@functools.cache
def catalogued() -> frozenset:
    """The numbers in OSA's Threat Catalogue. A retired one isn't among them."""
    return frozenset(t["id"] for t in json.loads(CATALOGUE.read_text(encoding="utf-8"))["threats"])


@functools.cache
def in_use() -> frozenset:
    return frozenset(load_patterns())


@functools.cache
def archived() -> frozenset:
    entries = json.loads((PATTERNS / "_manifest.json").read_text(encoding="utf-8"))["patterns"]
    return frozenset(entry["id"] for entry in entries if entry.get("status") == "deprecated")


def stray_links(pattern: dict) -> set:
    """Addresses the text links to that aren't among the references, and links where the site prints plain text"""
    cited = {r.get("url") for r in pattern.get("references", [])}
    linked = {"content": pattern.get("content"), "areas": (pattern.get("examples") or {}).get("Developing Areas")}
    # preconditions are data, and no page prints them
    if isinstance(linked["content"], dict):
        linked["content"] = {k: v for k, v in linked["content"].items() if k != "preconditions"}
    addresses = [url for _, url in LINK.findall(json.dumps(linked, ensure_ascii=False))]
    everywhere = [url for _, url in LINK.findall(json.dumps(pattern, ensure_ascii=False))]
    return {url for url in addresses if url not in cited} | set((collections.Counter(everywhere) - collections.Counter(addresses)))


def findings(pattern: dict, withdrawn: set) -> dict:
    """The items in one pattern that miss each rule: {rule: {item, ...}}"""
    found = collections.defaultdict(set)
    content = pattern.get("content", {})
    controls = pattern.get("controls", [])
    listed = {c["id"] for c in controls}
    critical = {c["id"] for c in controls if c.get("emphasis") == "critical"}
    threats = pattern.get("threats", [])
    mitigating = {cid for t in threats for cid in t.get("mitigatedBy", [])}

    if not is_summary(pattern.get("summary", "")):
        found["summary"].add(f"{len(pattern.get('summary', ''))} characters")
    found["sections"] |= {s for s in SECTIONS if not content.get(s)}
    offers = content.get("tradeOffs", [])
    if not 3 <= len(offers) <= 4:
        found["trade-offs"].add(f"{len(offers)} decisions")
    found["trade-offs"] |= {t.get("choice", "no choice") for t in offers
                            if t.get("choice", ".").endswith(".") or not all(t.get(k, "").endswith(".") for k in ("gain", "cost", "advice"))}
    if not controls:
        found["controls-listed"].add("none")
    found["controls-current"] |= listed & withdrawn
    if controls and len(critical) * 2 > len(controls):
        found["critical-is-a-minority"].add("over half")
    found["critical-has-threat"] |= critical - mitigating
    found["control-has-threat"] |= listed - critical - mitigating

    ids = collections.Counter(t.get("id", "") for t in threats)
    found["threat-id"] |= {i or "no id" for i, n in ids.items() if n > 1 or not THREAT_ID.fullmatch(i)}
    for threat in threats:
        name = threat.get("id", "no id")
        named = set(threat.get("mitigatedBy", []))
        if not threat.get("description"):
            found["threat-described"].add(name)
        if len(named) < 2:
            found["threat-has-two-controls"].add(name)
        # With no control list at all, "controls-listed" says it once
        found["threat-controls-listed"] |= {f"{name} {cid}" for cid in named - listed} if controls else set()
    if controls:
        found["text-controls-listed"] |= controls_in(content.get("keyControlAreas", [])) - listed

    families = dict(collections.Counter(c["id"][:2] for c in controls))
    stated = pattern.get("controlFamilySummary") or {}
    found["family-counts"] |= {f for f in set(families) | set(stated) if families.get(f, 0) != stated.get(f, 0)}

    references = pattern.get("references", [])
    if len(references) < 5:
        found["references"].add("fewer than five")
    found["references"] |= {r.get("title") or "no title" for r in references
                            if not (r.get("title") and r.get("note") and str(r.get("url", "")).startswith("https://"))}

    found["links"] |= stray_links(pattern)
    prose = [pattern.get("description", ""), content, pattern.get("legend", ""),
             [t.get("description", "") for t in threats]]
    found["plain-text"] |= {tag.split()[0].strip("</>") for text in texts(prose) for tag in HTML.findall(text)}
    found["british-spelling"] |= {word.lower() for text in texts([prose, pattern.get("examples", {})])
                                  for word in AMERICAN.findall(HTML.sub(" ", text))}
    found.update(form_findings(pattern))
    found.update(model_findings(pattern))
    found.update(graph_findings(pattern))
    return {rule: items for rule, items in found.items() if items}


def words(value) -> int:
    return sum(len(text.split()) for text in texts(value))


def outside(sizes: dict, limits: dict) -> set:
    return {f"{name}: {sizes[name]}, and the limits are {low} and {high}" for name, (low, high) in limits.items()
            if not low <= sizes[name] <= high}


def form_findings(pattern: dict) -> dict:
    """The items in one pattern that miss the form the library took in December 2026."""
    found = collections.defaultdict(set)
    content, about = pattern.get("content", {}), pattern.get("metadata", {})
    controls, threats = pattern.get("controls", []), pattern.get("threats", [])
    related, boundaries = set(pattern.get("relatedPatterns", [])), pattern.get("relatedPatternBoundaries") or {}
    model = pattern.get("architecture") or {}

    if about.get("classification") not in AREAS:
        found["area"].add(str(about.get("classification")))
    sizes = {"controls": len(controls), "threats": len(threats), "references": len(pattern.get("references", []))}
    if model:
        sizes |= {"zones": len(model["zones"]), "steps": len(model["flows"]), "actors": sum("role" in c for c in model["components"])}
    else:
        found["model"].add("none")
    found["size"] |= outside(sizes, {name: limits for name, limits in SIZES.items() if name in sizes})
    found["length"] |= outside({s: words(content.get(s, "")) for s in WORDS}, WORDS)

    found["control-fields"] |= {f"{c['id']} {field}" for c in controls for field in ("functions", "tier", "effort") if not c.get(field)}
    found["text-names-controls"] |= {c["id"] for c in controls} - controls_in(content.get("keyControlAreas", []))
    if any("catalogueId" in t for t in threats):
        found["threat-catalogued"] |= {f"{t.get('id', 'no id')} {t.get('catalogueId', 'names none')}" for t in threats if t.get("catalogueId") not in catalogued()}
    found["threat-status"] |= {t.get("id", "no id") for t in threats if not t.get("status")}
    found["related-boundaries"] |= {i for i in related ^ set(boundaries)} | {i for i in related if not boundaries.get(i)}

    # What a reader reads, without the names and addresses of other people's documents
    told = {key: value for key, value in pattern.items()
            if key not in ("$schema", "id", "slug", "url", "metadata", "references", "relatedPatternNames", "archimateView")}
    lines = [*texts(told)]
    found["patterns-in-use"] |= {i for text in [*lines, *related] for i in re.findall(r"\bSP-\d{3}\b", text)} & archived()
    found["plain-words"] |= {match.lower() for text in lines for match in UNWANTED.findall(text)}
    found["sentence-length"] |= {f"{len(s.split())} words: {' '.join(s.split()[:8])} ..." for text in lines
                                 for s in re.split(r"(?<=[.!?])\s+|\n+", text) if len(s.split()) > LONGEST_SENTENCE}

    page, drawing = pattern.get("url", ""), pattern.get("diagram", {}).get("svg", "")
    if page not in {f"https://www.opensecurityarchitecture.org/patterns/{name}" for name in (pattern["id"].lower(), pattern.get("slug"))}:
        found["addresses"].add(page or "no url")
    if not re.fullmatch(r"/images/drawn/[A-Za-z0-9_-]+\.svg", drawing):
        found["addresses"].add(drawing or "no diagram.svg")
    first, last = (str(about.get(key, "")) for key in ("datePublished", "dateModified"))
    if not (is_day(first) and is_day(last) and first <= last):
        found["dates"].add(f"{first or 'no date'} and {last or 'no date'}")
    elif about.get("release") != f"{last[2:4]}.{last[5:7]}":
        found["dates"].add(f"release {about.get('release')}, changed {last}")
    found["authors"] |= set(about.get("authors") or ["none"]) - FOUNDERS
    return found


def is_day(text: str) -> bool:
    try:
        return datetime.date.fromisoformat(text).isoformat() == text
    except ValueError:
        return False


def model_findings(pattern: dict) -> dict:
    """The items in a pattern's model (its "architecture") that miss a rule. A pattern without one has none."""
    model = pattern.get("architecture")
    if not model:
        return {}
    found = collections.defaultdict(set)
    zones = [z["id"] for z in model["zones"]]
    phases = {p["id"] for p in model.get("phases", [])}
    zone_of = {c["id"]: c["zone"] for c in model["components"]}
    controls = pattern.get("controls", [])
    listed = {c["id"] for c in controls}
    critical = {c["id"] for c in controls if c.get("emphasis") == "critical"}
    people = {c["id"] for c in model["components"] if "role" in c}
    at_a_step = set()
    ids = collections.Counter([*zones, *(c["id"] for c in model["components"]), *(f["id"] for f in model["flows"])])
    found["model-links"] |= {f"{i} is used twice" for i, n in ids.items() if n > 1}
    found["model-links"] |= {f"{c}: no zone {z}" for c, z in zone_of.items() if z not in zones}
    found["model-links"] |= {f"nothing sits in {z}" for z in zones if z not in zone_of.values()}
    found["model-links"] |= link_problems(model)
    for flow in model["flows"]:
        ends, acting = (flow["from"], flow["to"]), set(flow["controls"])
        at_a_step |= acting
        found["model-links"] |= {f"{flow['id']}: no component {end}" for end in ends if end not in zone_of}
        found["model-links"] |= {f"{flow['id']}: {cid} is not listed" for cid in acting - listed}
        if (phases or flow.get("phase")) and flow.get("phase") not in phases:
            found["model-links"].add(f"{flow['id']}: no phase {flow.get('phase')}")
        if zone_of.get(ends[0]) != zone_of.get(ends[1]) and not set(ends) <= people and not (acting & PROVES_WHO and acting & ENCRYPTS):
            found["model-boundaries"].add(flow["id"])
    found["model-has-critical"] |= critical - at_a_step
    if sum(bool(critical & set(flow["controls"])) for flow in model["flows"]) < 4:
        found["model-tile"].add("fewer than four")
    found["model-tests"] |= {f["id"] for f in model["flows"] if "expect" not in f.get("test", "").lower()}
    busy = {f[end] for f in model["flows"] for end in ("from", "to")} | {c["runsOn"] for c in model["components"] if "runsOn" in c}
    found["model-parts"] |= {c["id"] for c in model["components"] if c["id"] not in busy and not {"answersFor", "partOf", "runsOn"} & set(c)}
    found["model-icons"] |= {x["icon"] for part in ("zones", "components", "flows") for x in model[part] if "icon" in x} - icons()
    owned = collections.Counter(cid for c in model["components"] for cid in c.get("answersFor", []))
    found["model-owners"] |= {f"nobody answers for {cid}" for cid in listed - set(owned)}
    found["model-owners"] |= {f"{n} actors answer for {cid}" for cid, n in owned.items() if n > 1}
    found["model-owners"] |= {f"{cid} is not listed" for cid in set(owned) - listed}
    found["model-people"] |= people_among_systems(model)
    found["model-map"] |= map_problems(model)
    found["model-threats"] |= threat_problems(pattern)
    found["model-routes"] |= route_problems(model)
    found["model-headings"] |= {f"{f['id']}: {f['does']}" for f in model["flows"]
                                if VAGUE.search(f.get("does", "")) or re.match(r"(?:The|A|An|And|Or|Then)\b", f.get("does", ""))}
    found["model-see"] |= {f"{f['id']}: {f['see']}" for f in model["flows"]
                           if "see" in f and (f["see"] == pattern["id"] or f["see"] not in in_use())}
    lines = " ".join([*(f.get(k, "") for f in model["flows"] for k in ("note", "test")), *(z.get("trust", "") for z in model["zones"])])
    found["model-abbreviations"] |= {form for form in ABBREVIATION.findall(CONTROL_ID.sub("", lines))
                                   if not {form, form.removesuffix("s")} & spelled_out()}
    return found


def graph_findings(pattern: dict) -> dict:
    """The items that miss a rule about the fields of format 1.1, which join a pattern to the others in one graph."""
    parts = [c for c in pattern.get("architecture", {}).get("components", []) if "role" not in c]
    threats = pattern.get("threats", [])
    typed = {c["id"] for c in parts if "type" in c}
    whole = {c["partOf"] for c in parts if "partOf" in c and c["id"] in typed}
    stopped = [t for t in threats if "stoppedBy" in t]
    found = {"format": set(), "threat-stops": set(), "part-types": set()}
    if (typed or stopped) and pattern.get("formatVersion", "1.0") == "1.0":
        found["format"].add("1.1")
    if typed:
        found["part-types"] = {f"{c['id']} has no type" for c in parts if c["id"] not in typed | whole}
        found["part-types"] |= {c["type"] for c in parts if "type" in c} - part_types()
    if stopped or pattern.get("formatVersion", "1.0") != "1.0":
        found["threat-stops"] = {f"{t['id']} does not say" for t in threats if "stoppedBy" not in t}
        for t in stopped:
            found["threat-stops"] |= stop_problems(t)
    return found


def stop_problems(threat: dict) -> set:
    """What is wrong with the sets of controls that stop one threat."""
    ways = [frozenset(way["controls"]) for way in threat["stoppedBy"]]
    problems = {f"{threat['id']}: {cid} is not in mitigatedBy" for way in ways for cid in way - set(threat.get("mitigatedBy", []))}
    if any(a <= b for i, a in enumerate(ways) for j, b in enumerate(ways) if i != j):
        problems.add(f"{threat['id']}: one set holds another")
    if threat.get("status") == "mitigated" and not ways:
        problems.add(f"{threat['id']}: mitigated, and nothing stops it")
    return problems


def people_among_systems(model: dict) -> set:
    """The people in a zone whose name says it holds systems or tools."""
    things = {z["id"]: z["name"] for z in model["zones"] if re.search(r"\b(?:systems?|tools?)\b", z.get("name", ""), re.I)}
    return {f"{c['id']} stands in {things[c['zone']]}" for c in model["components"] if "role" in c and c["zone"] in things}


def link_problems(model: dict) -> set:
    """What is wrong with the parts a component is made of, and with what a component runs on."""
    parts = {c["id"]: c for c in model["components"]}
    inside = {i: c["partOf"] for i, c in parts.items() if "partOf" in c}
    problems = {f"{i}: no component {c[link]}" for i, c in parts.items() for link in ("partOf", "runsOn") if link in c and c[link] not in parts}
    problems |= {f"{i} is part of {whole}, which is a part itself" for i, whole in inside.items() if whole in inside}
    problems |= {f"{i} is in another zone than {whole}" for i, whole in inside.items() if whole in parts and parts[whole]["zone"] != parts[i]["zone"]}
    problems |= {f"{f['id']}: {end} is a part, so the step goes to {inside[end]}" for f in model["flows"] for end in (f["from"], f["to"]) if end in inside}
    # Drawn as a line between two boxes, so both need one
    problems |= {f"{i} and what it runs on each need a box" for i, c in parts.items() if "runsOn" in c and (i in inside or c["runsOn"] in inside or c["runsOn"] == i)}
    return problems


def width_inside(name: str) -> float:
    """How wide a part is when the website draws it inside another's box (widthOf in its src/lib/pattern-drawing.mjs)."""
    sizes = ((re.compile(r"[iljtf.,:;'|!I]"), 0.3), (re.compile(r"[mwMW@]"), 0.89), (re.compile(r"[A-Z0-9]"), 0.66), (re.compile(" "), 0.28))
    return sum(next((em for kind, em in sizes if kind.match(letter)), 0.56) for letter in name) * 11 * 1.06 + 34


def map_problems(model: dict) -> set:
    """What is wrong with where a model's map puts its parts."""
    problems = set()
    if sum(1 for z in model["zones"] if z.get("protected")) != 1:
        problems.add("one zone is protected")
    places = collections.defaultdict(list)
    for row, line in enumerate(model.get("map", [])):
        for column, part in enumerate(line.split(" ")):
            if part != ".":
                places[part].append((row, column))
    # A part of another stands inside its box
    parts = {c["id"]: c["zone"] for c in model["components"] if "partOf" not in c}
    problems |= {f"{p} has no place" for p in set(parts) - set(places)} | {f"no component {p}" for p in set(places) - set(parts)}
    blocks = {}
    for part, at in places.items():
        rows, columns = {r for r, _ in at}, sorted(c for _, c in at)
        if len(rows) > 1 or columns[-1] - columns[0] >= len(columns):
            problems.add(f"{part} is in two places")
        blocks.setdefault(parts.get(part), []).extend(at)
    # A box is 136 wide, and 182 more for each column after the first. The drawing stops at a part that doesn't fit
    room = {part: 116 + 182 * (len(at) - 1) for part, at in places.items()}
    problems |= {f"{c['id']} is too wide for the box of {c['partOf']}: repeat {c['partOf']} in its row, or shorten the name" for c in model["components"]
                 if c.get("partOf") in room and width_inside(c.get("name", "")) > room[c["partOf"]]}
    # A zone's box runs round all its parts, so another zone's part inside it would look like its own
    for zone, at in blocks.items():
        (top, bottom), (left, right) = ((min(v), max(v)) for v in zip(*at))
        problems |= {f"{part} stands in {zone}" for part, spots in places.items() if parts.get(part) != zone
                     for r, c in spots if top <= r <= bottom and left <= c <= right}
    return problems


def threat_problems(pattern: dict) -> set:
    """What is wrong with where the threats strike, and with the steps against them. The website draws them over the map."""
    model, threats = pattern["architecture"], pattern.get("threats", [])
    if not any({"at", "steps"} & set(t) for t in threats):
        return set()
    flows = {f["id"]: set(f["controls"]) for f in model["flows"]}
    places = {x["id"] for part in ("zones", "components", "flows") for x in model[part]}
    problems = set()
    for threat in threats:
        name, steps, answers = threat.get("id", "no id"), threat.get("steps", []), set(threat.get("mitigatedBy", []))
        if threat.get("at") not in places:
            problems.add(f"{name}: strikes {threat.get('at', 'no place')}")
        if not steps:
            problems.add(f"{name}: no step against it")
        problems |= {f"{name}: no step {s}" for s in steps if s not in flows}
        problems |= {f"{name}: {s} has none of its controls" for s in steps if s in flows and not flows[s] & answers}
        if [s for s in flows if s in steps] != [s for s in steps if s in flows]:
            problems.add(f"{name}: its steps are out of order")
    return problems


def route_problems(model: dict) -> set:
    """The routes a model names that its own steps get round. This proves the model, not anyone's network.
    A path ends at a person: a report to somebody who then acts is a decision, not a way through."""
    zone = {c["id"]: c["zone"] for c in model["components"]}
    people = {c["id"] for c in model["components"] if "role" in c}
    steps = [(f["from"], f["to"]) for f in model["flows"]]

    def reach(start: str, without: str = "") -> set:
        seen, todo = set(), [c for c in zone if zone[c] == start]
        while todo:
            part = todo.pop()
            if part not in seen and part != without:
                seen.add(part)
                todo += [to for at, to in steps if at == part and (zone[part] == start or part not in people)]
        return {zone[part] for part in seen if part in zone}

    problems = set()
    for route in model.get("routes", []):
        start, end, through = route["from"], route["to"], route["through"]
        name = f"{start} to {end} through {through}"
        if zone.get(through, start) in (start, end) or not {start, end} <= set(zone.values()):
            problems.add(f"{name}: names two places and a part that stands between them")
        elif end not in reach(start):
            problems.add(f"{name}: no steps lead there")
        elif end in reach(start, through):
            problems.add(f"{name}: a path goes round it")
        if any((zone.get(a), zone.get(b)) == (end, start) for a, b in steps):
            problems.add(f"{name}: a step goes straight back")
    return problems


def load_patterns() -> dict:
    loaded = {}
    for path in sorted(PATTERNS.glob("SP-*.json")):
        pattern = json.loads(path.read_text(encoding="utf-8"))
        if pattern["id"] not in SKIP_IDS and pattern.get("metadata", {}).get("status") not in SKIP_STATUS:
            loaded[pattern["id"]] = pattern
    return loaded


def scan() -> dict:
    withdrawn, patterns = withdrawn_controls(), load_patterns()
    found = {pid: findings(pattern, withdrawn) for pid, pattern in patterns.items()}
    choices = collections.Counter(t["choice"].lower() for p in patterns.values() for t in p["content"].get("tradeOffs", []))
    for pid, pattern in patterns.items():
        if shared := {t["choice"] for t in pattern["content"].get("tradeOffs", []) if choices[t["choice"].lower()] > 1}:
            found[pid].setdefault("trade-offs", set()).update(shared)
    return found


def compare(found: dict, record: dict) -> tuple:
    """New gaps, and entries in the record that no longer stand, as lines to print."""
    new, fixed = [], []
    open_items, kept = record.get("open", {}), record.get("kept", {})
    for pid in sorted(set(found) | set(open_items) | set(kept)):
        for rule in sorted(set(found.get(pid, {})) | set(open_items.get(pid, {})) | set(kept.get(pid, {}))):
            now = found.get(pid, {}).get(rule, set())
            waiting = set(open_items.get(pid, {}).get(rule, []))
            accepted = set(kept.get(pid, {}).get(rule, {}))
            wanted = RULES.get(rule)
            if wanted is None:
                fixed.append(f"{pid}: scripts/pattern_open_items.json names a rule that does not exist, {rule!r}")
                continue
            if now - waiting - accepted:
                new.append(f"{pid}: {wanted} ({rule}): {', '.join(sorted(now - waiting - accepted))}")
            if (waiting | accepted) - now:
                fixed.append(f"{pid}: {rule} is met for {', '.join(sorted((waiting | accepted) - now))}. "
                             "Take it off the list: python3 scripts/check_patterns.py --prune")
    return new, fixed


def what_a_reader_sees(pattern: dict) -> dict:
    """The pattern without its date, its area, the names sync_nist.py writes, its line on the pattern list,
    and the fields that only a program reads."""
    copy = json.loads(json.dumps(pattern))
    for field in ("version", "dateModified", "classification"):
        copy.get("metadata", {}).pop(field, None)
    for control in copy.get("controls", []):
        control.pop("name", None)
    for threat in copy.get("threats", []):
        threat.pop("stoppedBy", None)
    for part in copy.get("architecture", {}).get("components", []):
        part.pop("type", None)
    for field in ("formatVersion", "relatedPatternNames", "summary"):
        copy.pop(field, None)
    return copy


def date_problem(before: dict, after: dict, today: datetime.date):
    """Why this change's dateModified is wrong, or None."""
    if what_a_reader_sees(before) == what_a_reader_sees(after):
        return None
    old, new = (p.get("metadata", {}).get("dateModified", "") for p in (before, after))
    # A second change within two days of the first may keep its date
    recent = (today - datetime.timedelta(days=2)).isoformat()
    if new > (today + datetime.timedelta(days=1)).isoformat():
        return f"dateModified is {new}, which is still to come"
    if new < old or (new == old and old < recent):
        return f"the pattern has changed and dateModified still says {new or 'nothing'}: set it to the day of the change"
    return None


def status_problem(before, after: dict):
    """Why this pattern may not have the status it has, or None. `before` is None for a new pattern."""
    about = after.get("metadata", {})
    if about.get("status") == "draft" or (before and before.get("metadata", {}).get("status") != "draft"):
        return None
    if before is None:
        return f"a new pattern is a draft until somebody besides its authors has reviewed it, and this one is {about.get('status')}"
    if set(about.get("reviewers") or []) - set(about.get("authors") or []):
        return None
    return "leaves draft, and metadata.reviewers names nobody besides its authors"


def changes_since(base: str) -> list:
    """What is wrong with how each pattern has changed since a commit."""
    def git(*words):
        return subprocess.run(["git", "-C", str(ROOT), *words], capture_output=True, text=True, check=True).stdout

    # By number, so that a file with a new name is still the same pattern
    files = {Path(line).name[:6]: line for line in git("ls-tree", "--name-only", base, "data/patterns/").splitlines()}
    problems = []
    for pid, pattern in load_patterns().items():
        before = json.loads(git("show", f"{base}:{files[pid]}")) if pid in files else None
        found = [status_problem(before, pattern), before and date_problem(before, pattern, datetime.date.today())]
        problems += [f"{pid}: {problem}" for problem in found if problem]
    return problems


def read_record() -> dict:
    return json.loads(OPEN_ITEMS.read_text(encoding="utf-8")) if OPEN_ITEMS.exists() else {"open": {}, "kept": {}}


def number_problems(ids, reserved: dict) -> list:
    """A pattern whose number is still on the reserved list: taken twice, or left on it. And an entry the website can't show."""
    unfit = [f"{pid}: its entry in data/patterns/_reserved.json needs a founder's alias in `by`, a title, a summary of 30 to 80 "
             "characters with no full stop, and one of the twelve areas" for pid, entry in sorted(reserved.items())
             if entry.get("by") not in FOUNDERS or not entry.get("title") or entry.get("area") not in AREAS
             or not is_summary(entry.get("summary", ""))]
    return unfit + [f"{pid}: {reserved[pid]['by']} reserved this number in data/patterns/_reserved.json. If this is their pattern, "
            "remove the line. If not, take the next free number" for pid in sorted(set(ids) & set(reserved))]


def shared_threats(patterns: dict) -> list:
    """The threat ids that two patterns use, so that an id names one threat wherever it is quoted."""
    users = collections.defaultdict(list)
    for pid, pattern in patterns.items():
        for threat in pattern.get("threats", []):
            users[threat["id"]].append(pid)
    return [f"{', '.join(pids)}: all use {tid}. Give each pattern letters of its own" for tid, pids in sorted(users.items()) if len(set(pids)) > 1]


def check() -> list:
    new, fixed = compare(scan(), read_record())
    reserved = json.loads(RESERVED.read_text(encoding="utf-8"))["numbers"]
    return new + fixed + shared_threats(load_patterns()) + number_problems((path.name[:6] for path in PATTERNS.glob("SP-*.json")), reserved)


def prune() -> int:
    """Take what has been fixed off the list. Adds nothing: a new gap is for its author to close."""
    found, record, gone = scan(), read_record(), 0
    for pid in list(record["open"]):
        for rule in list(record["open"][pid]):
            still = sorted(set(record["open"][pid][rule]) & found.get(pid, {}).get(rule, set()))
            gone += len(record["open"][pid][rule]) - len(still)
            record["open"][pid][rule] = still
            if not still:
                del record["open"][pid][rule]
        if not record["open"][pid]:
            del record["open"][pid]
    write_record(record)
    return gone


def write_record(record: dict) -> None:
    OPEN_ITEMS.write_text(json.dumps(record, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def summary() -> str:
    counts = collections.Counter()
    for rules in read_record()["open"].values():
        for rule, items in rules.items():
            counts[rule] += len(items)
    return f"{sum(counts.values())} open items: " + ", ".join(f"{rule} {n}" for rule, n in counts.most_common())


def main() -> None:
    arguments = sys.argv[1:]
    if arguments == ["--prune"]:
        print(f"Taken off the list: {prune()}")
        return
    base = arguments[1] if len(arguments) == 2 and arguments[0] == "--base" else None
    if arguments and base is None:
        sys.exit("Usage: check_patterns.py [--prune | --base <commit>]")
    problems = check() + (changes_since(base) if base else [])
    for line in problems:
        print(f"  FAIL: {line}")
    print(f"  {len(load_patterns())} patterns checked against {len(RULES)} rules, {len(problems)} problems. {summary()}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
