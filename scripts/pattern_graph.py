#!/usr/bin/env python3
"""Every pattern as part of one graph, and the questions it answers.

    python3 scripts/pattern_graph.py                      what the graph holds
    python3 scripts/pattern_graph.py --out graph.json     write it, for any other program
    python3 scripts/pattern_graph.py ask reach T1078 nis2
    python3 scripts/pattern_graph.py ask                  the questions, with what each takes

The graph is made from the pattern, control and ATT&CK files each time, in under a second, and
nothing is kept: the files stay the one source. docs/pattern-graph.md says what it is for.

A node is {"id", "type", "name"} and a link is [from, kind, to]. The ids are the ones the files
use (SP-026, SC-12, T1078), and a thing that lives in one pattern has the pattern's id in front
(SP-026/vault). LINKS says what each kind of link means.
"""
import collections
import inspect
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "data"

LINKS = {
    "has": "a pattern has a zone, a part, a step or a threat",
    "in": "a part is in a zone",
    "part-of": "a part is a piece of another part",
    "runs-on": "a part runs on another part",
    "plays": "an actor plays one of OSA's roles",
    "answers-for": "an actor is accountable for a control in this pattern",
    "from": "a step starts at a part",
    "to": "a step ends at a part",
    "then": "a step comes before the next one in the pattern's order",
    "uses": "a pattern lists a control, or a step carries it out",
    "critical": "a control is critical in a pattern",
    "covers": "a step is covered in depth by another pattern",
    "related": "a pattern names another as related",
    "names": "a threat names a control that acts against it",
    "is": "a threat is an example of an attack technique",
    "strikes": "a threat lands on a part, a step or a zone",
    "meets": "a control relates to a clause of a framework",
}


class NotYet(Exception):
    """The patterns don't yet record what the question needs. The message says what is missing."""


class Graph:
    def __init__(self):
        self.nodes, self.links = {}, []
        self._out, self._in = collections.defaultdict(list), collections.defaultdict(list)

    def add(self, id, type, name, **more):
        self.nodes[id] = {"id": id, "type": type, "name": name, **more}

    def link(self, a, kind, b):
        self.links.append([a, kind, b])
        self._out[a, kind].append(b)
        self._in[b, kind].append(a)

    def out(self, id, kind):
        """What a node's links of one kind lead to."""
        return self._out.get((id, kind), [])

    def back(self, id, kind):
        """What leads to a node by links of one kind."""
        return self._in.get((id, kind), [])

    def of(self, type):
        return [n for n in self.nodes.values() if n["type"] == type]

    def loose_ends(self):
        """Links that lead to or from something the graph doesn't have. There should be none."""
        return [link for link in self.links if link[0] not in self.nodes or link[2] not in self.nodes]


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def build(root=ROOT):
    """The graph of every pattern in use."""
    listed = _read(root / "patterns" / "_manifest.json")["patterns"]
    in_use = {e["id"] for e in listed if e.get("status") != "deprecated"}
    patterns = [p for p in (_read(f) for f in sorted((root / "patterns").glob("SP-*.json"))) if p["id"] in in_use and "architecture" in p]
    controls = [c for c in (_read(f) for f in sorted((root / "controls").glob("[A-Z]*.json"))) if "id" in c]
    return from_files(patterns, controls)


def from_files(patterns, controls):
    g = Graph()
    for c in controls:
        g.add(c["id"], "control", c["name"], withdrawn=bool(c.get("withdrawn")))
        for framework, clauses in (c.get("compliance_mappings") or {}).items():
            for clause in clauses:
                g.add(f"{framework}/{clause}", "clause", clause, framework=framework)
                g.link(c["id"], "meets", f"{framework}/{clause}")
    for p in patterns:
        g.add(p["id"], "pattern", p["title"], status=p["metadata"].get("status"))
    for p in patterns:
        _pattern(g, p)
    return g


def _pattern(g, p):
    pid, model = p["id"], p["architecture"]
    here = lambda id: f"{pid}/{id}"
    step = lambda id: f"{pid}/step/{id}"

    def has(id, type, name, **more):
        g.add(id, type, name, pattern=pid, **more)
        g.link(pid, "has", id)

    for c in p["controls"]:
        g.link(pid, "uses", c["id"])
        if c.get("emphasis") == "critical":
            g.link(pid, "critical", c["id"])
    for other in p.get("relatedPatterns", []):
        g.link(pid, "related", other)
    for z in model["zones"]:
        has(f"{pid}/zone/{z['id']}", "zone", z["name"], protected=bool(z.get("protected")))
    for c in model["components"]:
        has(here(c["id"]), "part", c["name"], kind=c["kind"])
    for c in model["components"]:
        g.link(here(c["id"]), "in", f"{pid}/zone/{c['zone']}")
        for field, kind in (("partOf", "part-of"), ("runsOn", "runs-on")):
            if field in c:
                g.link(here(c["id"]), kind, here(c[field]))
        if "role" in c:
            g.add(f"role/{c['role']}", "role", c["role"].replace("-", " "))
            g.link(here(c["id"]), "plays", f"role/{c['role']}")
        for control in c.get("answersFor", []):
            g.link(here(c["id"]), "answers-for", control)
    before = None
    for f in model["flows"]:
        has(step(f["id"]), "step", f["does"])
        g.link(step(f["id"]), "from", here(f["from"]))
        g.link(step(f["id"]), "to", here(f["to"]))
        for control in f["controls"]:
            g.link(step(f["id"]), "uses", control)
        if "see" in f:
            g.link(step(f["id"]), "covers", f["see"])
        if before:
            g.link(before, "then", step(f["id"]))
        before = step(f["id"])
    places = {c["id"]: here(c["id"]) for c in model["components"]}
    places.update({f["id"]: step(f["id"]) for f in model["flows"] if f["id"] not in places})
    places.update({z["id"]: f"{pid}/zone/{z['id']}" for z in model["zones"] if z["id"] not in places})
    for t in p.get("threats", []):
        has(here(t["id"]), "threat", t["name"], status=t.get("status"))
        for control in t.get("mitigatedBy", []):
            g.link(here(t["id"]), "names", control)
        if "at" in t:
            g.link(here(t["id"]), "strikes", places[t["at"]])
        for ref in t.get("catalogueRefs", []):
            # ATT&CK's own ids stand alone, as the site uses them. Another catalogue's name goes in front
            technique = ref["id"] if ref["catalogue"] == "mitre-attack" else f"{ref['catalogue']}/{ref['id']}"
            g.add(technique, "technique", ref["id"], catalogue=ref["catalogue"])
            g.link(here(t["id"]), "is", technique)


# The questions. Each takes the graph first and answers with plain lists and dicts.

def _threats_of(g, technique):
    """A technique's threats, with its sub-techniques' when the technique has no dot."""
    names = [n["id"] for n in g.of("technique") if n["id"] == technique or n["id"].startswith(technique + ".")]
    return sorted({t for n in names for t in g.back(n, "is")})


def reach(g, technique, framework):
    """From an attack technique to the clauses of a framework, through the threats and controls of every pattern."""
    threats = _threats_of(g, technique)
    controls = sorted({c for t in threats for c in g.out(t, "names")})
    clauses = sorted({x for c in controls for x in g.out(c, "meets") if g.nodes[x]["framework"] == framework})
    return {"threats": threats, "patterns": sorted({g.nodes[t]["pattern"] for t in threats}), "controls": controls, "clauses": clauses}


def duties(g, role):
    """Where a role appears, and every control it is accountable for."""
    actors = g.back(f"role/{role}", "plays")
    return {"patterns": sorted({g.nodes[a]["pattern"] for a in actors}), "controls": sorted({c for a in actors for c in g.out(a, "answers-for")})}


def fewest(g, pattern):
    """The fewest controls that act against every threat of a pattern, at least one for each.

    This is the smallest hitting set, found exactly. A control in it acts against a threat, and may
    not stop the threat alone: see `without`."""
    sets = _least([frozenset(g.out(t, "names")) for t in g.out(pattern, "has") if g.nodes[t]["type"] == "threat"])
    best = [frozenset().union(*sets)]

    def apart(sets):
        """How many sets share nothing with each other: at least that many controls are needed."""
        count, seen = 0, set()
        for s in sorted(sets, key=len):
            if not s & seen:
                count, seen = count + 1, seen | s
        return count

    def go(sets, chosen):
        if not sets:
            best[0] = min(best[0], chosen, key=lambda s: (len(s), sorted(s)))
        elif len(chosen) + apart(sets) < len(best[0]):
            common = collections.Counter(c for s in sets for c in s)
            tried = frozenset()
            for c in sorted(min(sets, key=lambda s: (len(s), sorted(s))), key=lambda c: (-common[c], c)):
                rest = [s - tried for s in sets if c not in s]
                if all(rest):
                    go(_least(rest), chosen | {c})
                tried |= {c}
    go(sets, frozenset())
    return sorted(best[0])


def _least(sets):
    """The sets that hold no other: meeting these meets them all."""
    kept = []
    for s in sorted(set(sets), key=lambda s: (len(s), sorted(s))):
        if not any(k <= s for k in kept):
            kept.append(s)
    return kept


def only_through(g, pattern, part):
    """What the pattern's other parts reach only through this one: the parts that lose every path when it is out."""
    here, start = f"{pattern}/{part}", collections.defaultdict(set)
    for s in g.out(pattern, "has"):
        if g.nodes[s]["type"] == "step":
            start[g.out(s, "from")[0]].add(g.out(s, "to")[0])

    def reached(a, without=None):
        seen, todo = {a}, [a]
        while todo:
            for b in start[todo.pop()] - seen - {without}:
                seen.add(b)
                todo.append(b)
        return seen - {a}
    lost = {a: sorted(reached(a) - reached(a, here) - {here}) for a in list(start) if a != here}
    return {a: b for a, b in sorted(lost.items()) if b}


def shared(g, *patterns):
    """What two or more patterns have in common, and what they need together."""
    each = {p: {"controls": set(g.out(p, "uses")), "roles": {r for a in g.out(p, "has") for r in g.out(a, "plays")},
                "techniques": {x for t in g.out(p, "has") for x in g.out(t, "is")}} for p in patterns}
    return {what: {"all": sorted(set.intersection(*(e[what] for e in each.values()))), "together": sorted(set.union(*(e[what] for e in each.values())))}
            for what in ("controls", "roles", "techniques")}


def uncovered(g, root=ROOT):
    """The ATT&CK techniques that controls act against, by CTID's mapping, and no pattern has a threat for."""
    names = {t["id"]: t["name"] for t in _read(root / "mitre-attack" / "enterprise-attack.json")["techniques"]}
    acted_on = {pair["technique"].split(".")[0] for pair in _read(root / "mitre-attack" / "sp800-53-to-attack.json")["pairs"]}
    known = {n["id"].split(".")[0] for n in g.of("technique")}
    return {t: names[t] for t in sorted(acted_on - known)}


def weakest(g, control):
    """The threats that lose most when a control is missing: the ones that name the fewest others."""
    left = {t: len(g.out(t, "names")) - 1 for t in g.back(control, "names")}
    return [{"threat": t, "others": n} for t, n in sorted(left.items(), key=lambda x: (x[1], x[0]))]


# The questions the patterns can't answer yet. Each says what is missing, and tests/test_pattern_graph.py
# expects exactly these, so a fix here has to change the test too.

def fails(g, part_type):
    """What stops across every pattern when one kind of part fails, such as the sign-in service."""
    raise NotYet("a part has a name of its own in each pattern, and nothing says that two are the same kind of thing")


def without(g, pattern, control):
    """The threats a pattern no longer stops when one control is missing."""
    raise NotYet("a threat lists its controls, and nothing says which of them are needed together and which can stand in for each other")


def needs(g, pattern):
    """The patterns to put in place first."""
    raise NotYet("a related pattern has a sentence and no type, so 'depends on' and 'see also' look alike")


QUESTIONS = {f.__name__: f for f in (reach, duties, fewest, only_through, shared, uncovered, weakest, fails, without, needs)}


def written(g):
    """The graph as plain JSON."""
    return {"about": "Every OSA pattern in use as one graph, made from the files in osa-data by scripts/pattern_graph.py. "
                     "A link is [from, kind, to]. Licence: CC BY-SA 4.0, Open Security Architecture.",
            "kinds": LINKS, "nodes": list(g.nodes.values()), "links": g.links}


def main(argv):
    if argv[:1] == ["ask"] and (len(argv) < 2 or argv[1] not in QUESTIONS):
        for name, f in QUESTIONS.items():
            takes = [str(p) for p in list(inspect.signature(f).parameters.values())[1:] if p.default is p.empty]
            print(f"{name} {' '.join(takes)}\n    {inspect.getdoc(f).splitlines()[0]}")
        return 0
    g = build()
    if argv[:1] == ["ask"]:
        try:
            print(json.dumps(QUESTIONS[argv[1]](g, *argv[2:]), indent=2, ensure_ascii=False))
        except NotYet as gap:
            print(f"Not yet: {gap}.")
        return 0
    if argv[:1] == ["--out"] and len(argv) == 2:
        pathlib.Path(argv[1]).write_text(json.dumps(written(g), ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    elif argv:
        print(__doc__)
        return 2
    for what, count in (("nodes", collections.Counter(n["type"] for n in g.nodes.values())), ("links", collections.Counter(k for _, k, _ in g.links))):
        print(f"{sum(count.values())} {what}: " + ", ".join(f"{n} {k}" for k, n in count.most_common()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
