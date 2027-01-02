#!/usr/bin/env python3
"""
Help for writing a pattern. check_patterns.py says what is wrong with one.

    python3 scripts/pattern_tools.py limits          how much of each thing a pattern holds
    python3 scripts/pattern_tools.py new SP-063 "Managed File Transfer"   write an empty pattern with every field, to fill in
    python3 scripts/pattern_tools.py fill SP-063     write what follows from the rest: control names, counts, titles, the manifest
    python3 scripts/pattern_tools.py links SP-063    open every reference and print what it serves
    python3 scripts/pattern_tools.py icons [word]    how the patterns use each icon, or those that match a word
    python3 scripts/pattern_tools.py threats SP-063  the pattern beside the Threat Catalogue: main controls it lacks, and threats to consider

It needs the standard library, and curl for `links`.
"""

import collections
import datetime
import html
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_patterns as rules  # noqa: E402

MANIFEST = rules.PATTERNS / "_manifest.json"
AGENT = "osa-check/1.0 (+https://www.opensecurityarchitecture.org)"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def file_of(pid: str) -> Path:
    found = sorted(rules.PATTERNS.glob(f"{pid}-*.json"))
    if len(found) != 1:
        sys.exit(f"{pid}: {len(found)} files in data/patterns/ start with {pid}-, and there should be one")
    return found[0]


def filled(pattern: dict, names: dict, titles: dict) -> dict:
    """The pattern with every part that follows from another part written anew."""
    controls = [{**c, "name": names.get(c["id"], c.get("name", "")), "family": c["id"][:2]} for c in pattern["controls"]]
    pattern["controls"] = sorted(controls, key=lambda c: c["id"])
    pattern["controlFamilySummary"] = dict(sorted(collections.Counter(c["family"] for c in controls).items()))
    pattern["description"] = re.sub(r"\bMaps \d+ NIST\b", f"Maps {len(controls)} NIST", pattern["description"])
    pattern["relatedPatternNames"] = [titles[i] for i in pattern.get("relatedPatterns", [])]
    pattern.setdefault("url", f"https://www.opensecurityarchitecture.org/patterns/{pattern['id'].lower()}")
    changed = pattern["metadata"]["dateModified"]
    pattern["metadata"]["release"] = f"{changed[2:4]}.{changed[5:7]}"
    return pattern


def fill(pid: str) -> None:
    path, manifest = file_of(pid), read(MANIFEST)
    names = {c["id"]: c["name"] for c in read(rules.CONTROLS / "_manifest.json")["controls"]}
    entries = {e["id"]: e for e in manifest["patterns"]}
    pattern = filled(read(path), names, {i: e["title"] for i, e in entries.items()})
    write(path, pattern)
    entry = {"id": pid, "title": pattern["title"], "status": pattern["metadata"]["status"], "controls": len(pattern["controls"]), "file": path.name}
    if pid in entries and "status" not in entries[pid]:
        del entry["status"]  # some older entries have none
    entries[pid] = {**entries.get(pid, {}), **entry}
    manifest["patterns"] = [entries[i] for i in sorted(entries)]
    manifest["total_patterns"] = len(entries)
    write(MANIFEST, manifest)
    print(f"{pid}: {entry['controls']} controls, {len(pattern['threats'])} threats, {len(pattern.get('architecture', {}).get('flows', []))} steps")


def limits() -> None:
    """What the rules on size and length ask for. They are limits: a pattern outside one fails."""
    for title, sizes in (("How many", rules.SIZES), ("Words in each section", rules.WORDS)):
        print(title, *(f"  {name}: {low} to {high}" for name, (low, high) in sizes.items()), sep="\n")
    print(f"Words in a sentence\n  at most {rules.LONGEST_SENTENCE}\nCharacters in the summary\n  30 to 80\nSteps with a critical control\n  at least 4")


LEGEND = "The diagram reads from top to bottom. Each column is a place, and what the pattern assumes about it is under its name. Each numbered arrow is a step, with the controls that act there."


def new(pid: str, title: str) -> None:
    """An empty pattern, with every field the library's patterns have."""
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    path, today = rules.PATTERNS / f"{pid}-{slug}.json", datetime.date.today().isoformat()
    taken = [p.name for p in rules.PATTERNS.glob(f"{pid}-*.json")] or [f"{pid} in _reserved.json"] * (pid in read(rules.PATTERNS / "_reserved.json")["numbers"])
    if not re.fullmatch(r"SP-\d{3}", pid) or not slug or taken:
        sys.exit(f"{pid} {title}: " + (f"the number is taken by {taken[0]}" if taken else "give a number such as SP-063 and a title"))
    flow = {"id": "", "phase": "", "from": "", "to": "", "does": "", "note": "", "icon": "", "controls": [], "test": "Expect "}
    write(path, {
        "$schema": "../schema/pattern.schema.json", "formatVersion": "1.1", "id": pid, "slug": slug, "title": title, "summary": "", "description": "",
        "url": f"https://www.opensecurityarchitecture.org/patterns/{pid.lower()}",
        "metadata": {"version": "0.1", "release": "", "classification": "", "status": "draft", "type": "pattern", "datePublished": today, "dateModified": today,
                     "authors": [], "reviewers": [], "provenance": ""},
        "diagram": {"svg": f"/images/drawn/{pid.lower()}-{slug}.svg"},
        "architecture": {"zones": [{"id": "", "name": "", "trust": "", "protected": True}],
                         "components": [{"id": "", "name": "", "zone": "", "kind": "", "type": "", "icon": "", "description": ""},
                                        {"id": "", "name": "", "zone": "", "kind": "actor", "role": "", "description": "", "answersFor": []}],
                         "routes": [], "map": [], "phases": [{"id": "", "name": ""}], "flows": [flow]},
        "legend": LEGEND,
        "content": {**{section: "" for section in rules.SECTIONS}, "keyControlAreas": [],
                    "tradeOffs": [{"choice": "", "gain": "", "cost": "", "advice": ""}], "preconditions": []},
        "examples": {"Developing Areas": []}, "references": [{"title": "", "url": "https://", "note": ""}],
        "relatedPatterns": [], "relatedPatternNames": [], "relatedPatternBoundaries": {},
        "controls": [{"id": "", "name": "", "family": "", "emphasis": "", "functions": [], "tier": "", "effort": ""}], "controlFamilySummary": {},
        "threats": [{"id": "T-XXX-001", "name": "", "description": "", "mitigatedBy": [], "stoppedBy": [], "status": "", "reason": "", "catalogueRefs": []}],
    })
    print(f"{path.relative_to(rules.PATTERNS.parent.parent)}: fill it in, then run fill {pid}")


def look(url: str) -> str:
    """What an address serves: its status, where it ends up and the page's title. For a PDF, only the headers."""
    if not url.startswith("https://"):
        return f"NOT HTTPS | {url}"
    pdf = url.lower().split("?")[0].endswith(".pdf")
    done = subprocess.run(["curl", "-sSL", "--max-time", "30", "-A", AGENT, "-w", "\n%{http_code} %{url_effective}",
                           *(["-I"] if pdf else ["--max-filesize", "6000000"]), url], capture_output=True)
    body, _, last = done.stdout.decode("utf-8", "replace").rpartition("\n")
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    shown = "a PDF" if pdf else " ".join(html.unescape(title.group(1)).split())[:120] if title else "no title"
    status, _, end = last.partition(" ")
    return " | ".join([status or done.stderr.decode()[:100], shown, *([f"now at {end}"] if end.rstrip("/") != url.rstrip("/") else [])])


def links(pid: str) -> None:
    references = read(file_of(pid)).get("references", [])
    with ThreadPoolExecutor(6) as pool:
        for reference, found in zip(references, pool.map(look, [r.get("url", "") for r in references])):
            print(f"{found}\n    {reference['title']}\n    {reference.get('url')}")
    print("\nA 403 or 202 can be a site that turns scripts away: open that one in a browser.")


def beside_the_catalogue(pattern: dict, entries: list) -> tuple:
    """(each threat it names with the main controls it lacks, the other threats whose main controls it has in full)"""
    own, named = {c["id"] for c in pattern["controls"]}, {t["catalogueId"] for t in pattern.get("threats", []) if t.get("catalogueId")}
    lacks = {e["id"]: [c["id"] for c in e["controls"] if c["id"] not in own] for e in entries}
    return {i: lacks[i] for i in lacks if i in named}, [i for i in lacks if not lacks[i] and i not in named]


def threats(pid: str) -> None:
    entries = read(rules.CATALOGUE)["threats"]
    names, size = {e["id"]: e["name"] for e in entries}, {e["id"]: len(e["controls"]) for e in entries}
    named, more = beside_the_catalogue(read(file_of(pid)), entries)
    print(f"{pid} names {len(named)} threats of the catalogue. Main controls it lacks:")
    for i, lacking in named.items():
        print(f"  {i} {names[i]}: " + (f"{', '.join(lacking)} ({size[i] - len(lacking)} of {size[i]} there)" if lacking else "none"))
    print(f"It has every main control for {len(more)} more. Does the threat strike one of its parts?")
    for i in more:
        print(f"  {i} {names[i]}")


def icon_use() -> dict:
    use = collections.defaultdict(lambda: {"steps": set(), "places and parts": set()})
    for pattern in rules.load_patterns().values():
        model = pattern.get("architecture", {})
        for step in model.get("flows", []):
            use[step["icon"]]["steps"].add(step["does"])
        for part in [*model.get("zones", []), *model.get("components", [])]:
            if "icon" in part:
                use[part["icon"]]["places and parts"].add(part["name"])
    return use


def icon_list(word: str = "") -> None:
    use = icon_use()
    for name, shows in read(rules.ICONS)["icons"].items():
        said = [f"{kind}: {'; '.join(sorted(items)[:8])}" for kind, items in use.get(name, {}).items() if items]
        line = f"{name} ({shows}) " + (" | ".join(said) or "not used yet")
        if word.lower() in line.lower():
            print(line)


def main() -> None:
    commands = {"limits": (limits, 0, 0), "new": (new, 2, 2), "fill": (fill, 1, 1), "links": (links, 1, 1), "icons": (icon_list, 0, 1),
                "threats": (threats, 1, 1)}
    name, *words = sys.argv[1:] or [""]
    if name not in commands or not commands[name][1] <= len(words) <= commands[name][2]:
        sys.exit(__doc__)
    commands[name][0](*words)


if __name__ == "__main__":
    main()
