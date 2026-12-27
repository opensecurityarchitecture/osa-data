#!/usr/bin/env python3
"""Every pattern as part of one graph, and the questions it answers.

    python3 scripts/pattern_graph.py                      what the graph holds
    python3 scripts/pattern_graph.py json > graph.json    print it, for any other program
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
    "typed": "a part is of a type, the same in every pattern",
    "covered-by": "a step, or a type of part, is covered in depth by a pattern",
    "related": "a pattern names another as related",
    "needs": "a pattern relies on another, which one of its preconditions names",
    "names": "a threat names a control that acts against it",
    "stopped-by": "a threat is stopped by a way, which is a set of controls",
    "takes": "a way to stop a threat takes this control, along with the others in the way",
    "is": "a threat is an example of an attack technique",
    "strikes": "a threat lands on a part, a step or a zone",
    "meets": "a control relates to a clause of a framework",
}


class NotYet(Exception):
    """The pattern doesn't record what the question needs. The message says what is missing."""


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
    return from_files(patterns, controls, _read(root / "part-types.json")["types"])


def from_files(patterns, controls, part_types=None):
    g = Graph()
    for c in controls:
        g.add(c["id"], "control", c["name"], withdrawn=bool(c.get("withdrawn")))
        for framework, clauses in (c.get("compliance_mappings") or {}).items():
            for clause in clauses:
                g.add(f"{framework}/{clause}", "clause", clause, framework=framework)
                g.link(c["id"], "meets", f"{framework}/{clause}")
    for p in patterns:
        g.add(p["id"], "pattern", p["title"], status=p["metadata"].get("status"), format=p.get("formatVersion", "1.0"),
              typed=any("type" in c for c in p["architecture"]["components"]))
    for id, t in (part_types or {}).items():
        g.add(f"type/{id}", "part-type", t["name"], means=t["means"])
        if "covered_by" in t:
            g.link(f"type/{id}", "covered-by", t["covered_by"])
    for p in patterns:
        _pattern(g, p)
    return g


def _pattern(g, p):
    pid, model = p["id"], p["architecture"]
    for c in p["controls"]:
        g.link(pid, "uses", c["id"])
        if c.get("emphasis") == "critical":
            g.link(pid, "critical", c["id"])
    for other in p.get("relatedPatterns", []):
        g.link(pid, "related", other)
    for other in sorted({c["pattern"] for c in p.get("content", {}).get("preconditions", []) if "pattern" in c}):
        g.link(pid, "needs", other)
    for z in model["zones"]:
        _has(g, pid, _zone(pid, z["id"]), "zone", z["name"], protected=bool(z.get("protected")))
    for c in model["components"]:
        _has(g, pid, _part(pid, c["id"]), "part", c["name"], kind=c["kind"])
    for c in model["components"]:
        _links_of_part(g, pid, c)
    for f in model["flows"]:
        _has(g, pid, _step(pid, f["id"]), "step", f["does"])
        _links_of_step(g, pid, f)
    for a, b in zip(model["flows"], model["flows"][1:]):
        g.link(_step(pid, a["id"]), "then", _step(pid, b["id"]))
    places = {}
    for things, named in ((model["zones"], _zone), (model["flows"], _step), (model["components"], _part)):
        places.update({x["id"]: named(pid, x["id"]) for x in things})
    for t in p.get("threats", []):
        _has(g, pid, _part(pid, t["id"]), "threat", t["name"], status=t.get("status"))
        _links_of_threat(g, _part(pid, t["id"]), t, places)


def _part(pattern, id):
    return f"{pattern}/{id}"


def _step(pattern, id):
    return f"{pattern}/step/{id}"


def _zone(pattern, id):
    return f"{pattern}/zone/{id}"


def _has(g, pattern, id, type, name, **more):
    g.add(id, type, name, pattern=pattern, **more)
    g.link(pattern, "has", id)


def _links_of_part(g, pid, c):
    here = _part(pid, c["id"])
    g.link(here, "in", _zone(pid, c["zone"]))
    for field, kind in (("partOf", "part-of"), ("runsOn", "runs-on")):
        if field in c:
            g.link(here, kind, _part(pid, c[field]))
    # `own` is no type: two patterns' own parts have nothing in common
    if c.get("type", "own") != "own":
        g.link(here, "typed", f"type/{c['type']}")
    if "role" in c:
        g.add(f"role/{c['role']}", "role", c["role"].replace("-", " "))
        g.link(here, "plays", f"role/{c['role']}")
    for control in c.get("answersFor", []):
        g.link(here, "answers-for", control)


def _links_of_step(g, pid, f):
    here = _step(pid, f["id"])
    g.link(here, "from", _part(pid, f["from"]))
    g.link(here, "to", _part(pid, f["to"]))
    for control in f["controls"]:
        g.link(here, "uses", control)
    if "see" in f:
        g.link(here, "covered-by", f["see"])


def _links_of_threat(g, here, t, places):
    for control in t.get("mitigatedBy", []):
        g.link(here, "names", control)
    if "stoppedBy" in t:
        g.nodes[here]["ways"] = len(t["stoppedBy"])
    for i, way in enumerate(t.get("stoppedBy", []), 1):
        g.add(f"{here}/way/{i}", "way", " + ".join(way["controls"]))
        g.link(here, "stopped-by", f"{here}/way/{i}")
        for control in way["controls"]:
            g.link(f"{here}/way/{i}", "takes", control)
    if "at" in t:
        g.link(here, "strikes", places[t["at"]])
    for ref in t.get("catalogueRefs", []):
        # ATT&CK's own ids stand alone, as the site uses them. Another catalogue's name goes in front
        technique = ref["id"] if ref["catalogue"] == "mitre-attack" else f"{ref['catalogue']}/{ref['id']}"
        g.add(technique, "technique", ref["id"], catalogue=ref["catalogue"])
        g.link(here, "is", technique)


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
    here, after = _part(pattern, part), collections.defaultdict(set)
    for s in g.out(pattern, "has"):
        if g.nodes[s]["type"] == "step":
            after[g.out(s, "from")[0]].add(g.out(s, "to")[0])
    lost = {a: sorted(_reached(after, a) - _reached(after, a, here) - {here}) for a in sorted(after) if a != here}
    return {a: b for a, b in lost.items() if b}


def _reached(after, start, without=None):
    """Everything a path of steps leads to, leaving one part out."""
    seen, todo = {start}, [start]
    while todo:
        new = after.get(todo.pop(), set()) - seen - {without}
        seen |= new
        todo += new
    return seen - {start}


def needs(g, pattern):
    """What has to be in place first: the patterns the preconditions name, and theirs in turn, in order.

    Patterns that rely on each other come together, as one group."""
    direct = {n["id"]: set(g.out(n["id"], "needs")) for n in g.of("pattern")}
    under = {p: _reached(direct, p) for p in {pattern, *_reached(direct, pattern)}}
    groups = {tuple(sorted({p, *(q for q in under[p] if p in under[q])})) for p in under}
    # A group needs everything that the groups before it need, and those groups too, so counting puts them in order
    order = sorted(groups, key=lambda group: (len(under[group[0]] | set(group)), group))
    return {"directly": sorted(direct[pattern]), "order": [list(group) for group in order]}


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


def gaps(g, most="2"):
    """The controls that frameworks ask for and few patterns use, the most asked for first."""
    found = []
    for c in g.of("control"):
        clauses, patterns = g.out(c["id"], "meets"), [x for x in g.back(c["id"], "uses") if g.nodes[x]["type"] == "pattern"]
        if clauses and not c["withdrawn"] and len(patterns) <= int(most):
            found.append({"control": c["id"], "name": c["name"], "frameworks": len({g.nodes[x]["framework"] for x in clauses}),
                          "clauses": len(clauses), "patterns": sorted(patterns)})
    return sorted(found, key=lambda x: (-x["frameworks"], -x["clauses"], x["control"]))


def weakest(g, control):
    """The threats that lose most when a control is missing: the ones that name the fewest others."""
    left = {t: len(g.out(t, "names")) - 1 for t in g.back(control, "names")}
    return [{"threat": t, "others": n} for t, n in sorted(left.items(), key=lambda x: (x[1], x[0]))]


def fails(g, part_type):
    """What stops in each pattern when every part of one type fails, such as the sign-in service.

    It gives the steps at those parts, and the controls that no other step carries out. The steps have
    an order and no recorded dependence on each other, so what later steps lose is not in the answer."""
    if f"type/{part_type}" not in g.nodes:
        raise ValueError(f"no part type is called {part_type}. data/part-types.json has the list")
    down = collections.defaultdict(set)
    for part in g.back(f"type/{part_type}", "typed"):
        down[g.nodes[part]["pattern"]] |= _goes_down_with(g, part)
    return {"patterns": {p: _without_parts(g, p, parts) for p, parts in sorted(down.items())}, "not_recorded": sum(not p["typed"] for p in g.of("pattern"))}


def _goes_down_with(g, part):
    """The part, the whole it is a piece of (a step goes to the whole), and all that runs on either."""
    down, todo = set(), [part]
    while todo:
        one = todo.pop()
        if one not in down:
            down.add(one)
            todo += [*g.out(one, "part-of"), *g.back(one, "runs-on")]
    return down


def _without_parts(g, pattern, parts):
    steps = [s for s in g.out(pattern, "has") if g.nodes[s]["type"] == "step"]
    lost = [s for s in steps if parts & {*g.out(s, "from"), *g.out(s, "to")}]
    still = {c for s in steps if s not in lost for c in g.out(s, "uses")}
    return {"parts": sorted(parts), "steps": lost, "controls": sorted({c for s in lost for c in g.out(s, "uses")} - still)}


def without(g, pattern, control):
    """The threats a pattern no longer stops when one control is missing: every way to stop them takes it."""
    return [t for t, ways in _ways(g, pattern).items() if ways and all(control in way for way in ways)]


def enough(g, pattern):
    """The fewest controls that stop every threat of a pattern that its controls can stop."""
    threats = {t: ways for t, ways in _ways(g, pattern).items() if ways}
    best = [frozenset().union(*(min(ways, key=len) for ways in threats.values()))]

    def go(left, chosen):
        left = [ways for ways in left if not any(way <= chosen for way in ways)]
        if not left:
            best[0] = min(best[0], chosen, key=lambda s: (len(s), sorted(s)))
        elif len(chosen) < len(best[0]):
            for way in sorted(min(left, key=len), key=lambda way: (len(way - chosen), sorted(way))):
                if len(chosen | way) <= len(best[0]):
                    go(left, chosen | way)
    go(list(threats.values()), frozenset())
    return {"controls": sorted(best[0]), "stops": sorted(threats), "stopped_by_none": sorted(set(_ways(g, pattern)) - set(threats))}


def _ways(g, pattern):
    """Each threat of a pattern with the sets of controls that stop it."""
    threats = [t for t in g.out(pattern, "has") if g.nodes[t]["type"] == "threat"]
    if not all("ways" in g.nodes[t] for t in threats):
        raise NotYet(f"{pattern} lists each threat's controls, and does not say which are needed together and which can stand in for each other (stoppedBy)")
    return {t: [frozenset(g.out(w, "takes")) for w in g.out(t, "stopped-by")] for t in threats}


QUESTIONS = {f.__name__: f for f in (reach, duties, fewest, enough, without, weakest, only_through, fails, needs, shared, uncovered, gaps)}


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
        except ValueError as wrong:
            print(wrong)
            return 1
        return 0
    if argv == ["json"]:
        print(json.dumps(written(g), ensure_ascii=False, separators=(",", ":")))
        return 0
    if argv:
        print(__doc__)
        return 2
    for what, count in (("nodes", collections.Counter(n["type"] for n in g.nodes.values())), ("links", collections.Counter(k for _, k, _ in g.links))):
        print(f"{sum(count.values())} {what}: " + ", ".join(f"{n} {k}" for k, n in count.most_common()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
