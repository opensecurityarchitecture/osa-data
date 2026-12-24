#!/usr/bin/env python3
"""
Help for writing a pattern. check_patterns.py says what is wrong with one.

    python3 scripts/pattern_tools.py fill SP-063     write what follows from the rest: control names, counts, titles, the manifest
    python3 scripts/pattern_tools.py links SP-063    open every reference and print what it serves
    python3 scripts/pattern_tools.py icons [word]    how the patterns use each icon, or those that match a word

It needs the standard library, and curl for `links`.
"""

import collections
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
    commands = {"fill": (fill, 1, 1), "links": (links, 1, 1), "icons": (icon_list, 0, 1)}
    name, *words = sys.argv[1:] or [""]
    if name not in commands or not commands[name][1] <= len(words) <= commands[name][2]:
        sys.exit(__doc__)
    commands[name][0](*words)


if __name__ == "__main__":
    main()
