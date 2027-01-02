#!/usr/bin/env python3
"""Give every pattern, every framework mapping and the threat catalogue a version, and record what each version changed.

Run it before you commit a change to one of them:

    python3 scripts/versions.py                          compares with origin/main and writes the versions
    python3 scripts/versions.py --why SP-069 "Why it changed, in a sentence."
    python3 scripts/versions.py --check <commit>         what CI runs: fails when a version is missing or wrong

A version has two numbers. The first goes up when the facts change: a pattern's controls,
steps or threats, a mapping's clauses, matches or coverage figures, or the catalogue's
threats, names or links. The second goes up when anything else a reader sees has changed. A draft stays at 0.x, and becomes 1.0 when it
leaves draft. A change is measured from the commit you compare with, so running the script
twice gives the same answer.

The version and its date go in the file's own `metadata`. The record of every version is in
data/versions.json, the newest first. An earlier version names the commit that holds its file.
"""

import datetime
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_patterns import what_a_reader_sees  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LEDGER = ROOT / "data" / "versions.json"
NUMBERS = ROOT / "data" / "framework-numbers.json"
FOLDERS = ("data/patterns", "data/framework-coverage")
CATALOGUE = "data/threat-catalogue.json"
ABOUT = (
    "Every version of every pattern (SP), framework mapping (FM) and the threat catalogue, the newest first. The first number "
    "goes up when the facts change: a pattern's controls, steps or threats, a mapping's clauses, matches or coverage figures, "
    "or the catalogue's threats, names or links. The second goes up when anything else a reader sees changes. A draft is 0.x. `says` is what changed, `changes` is the same for a "
    "program, and `why` is the reason where somebody gave one. An earlier version has the `commit` and the `file` that hold it. "
    "The record of changes before 27 December 2026 was worked out from this repository's history. There a pattern has one version "
    "for each edition, and a mapping has one for each time it changed. scripts/versions.py writes this file."
)
MAP, THREATS, NOTES = "map and steps", "wording of the threats", "notes on the controls"
PLACES = "where the threats strike on the map"
# The parts of a pattern, as its page names them
PARTS = {
    "title": "title", "description": "description", "references": "references", "examples": "examples",
    "relatedPatterns": "related patterns", "architecture": MAP, "threats": THREATS,
    "controls": NOTES, "keyControlAreas": "key control areas", "tradeOffs": "trade-offs",
    "assumptions": "assumptions", "typicalChallenges": "typical challenges", "indications": "when to use it",
    "contraIndications": "when not to use it", "threatResistance": "resistance against threats",
    "preconditions": "preconditions", "reviewers": "reviewers", "contributors": "contributors", "authors": "authors",
}
# The parts of a threat in the catalogue that only reword it
ENTRY_PARTS = {"definition": "descriptions", "rationale": "reasons", "group": "groups", "kind": "kinds"}
CLAUSE_PARTS = {"title": "titles", "rationale": "reasons", "gaps": "gaps", "section": "headings"}
RUN = "Run python3 scripts/versions.py"


def number_of(item: dict) -> str:
    """SP-026 for a pattern, FM-028 for a mapping, threat-catalogue for the catalogue."""
    return item.get("framework_number") or item.get("id") or ""


def is_mapping(item: dict) -> bool:
    return "clauses" in item


def count(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def listed(words: list) -> str:
    return words[0] if len(words) == 1 else f"{', '.join(words[:-1])} and {words[-1]}"


def came_and_went(added, removed, one: str, many: str = "", names=None, name_them: bool = True) -> str:
    """'3 controls added (AU-11, SC-21 and SI-12) and 1 removed (AC-17).'"""
    def named(items):
        if not name_them:
            return ""
        words = [names.get(i, i) for i in items] if names else list(items)
        return f" ({listed(words)})" if 0 < len(words) <= 6 else ""
    n_added, n_removed = len(added), len(removed)
    if n_added and n_removed:
        return f"{count(n_added, one, many)} added{named(added)} and {n_removed:,} removed{named(removed)}."
    if n_added or n_removed:
        items = added or removed
        return f"{count(len(items), one, many)} {'added' if added else 'removed'}{named(items)}."
    return ""


# ---- What changed ----------------------------------------------------------------------------

def pairs(mapping: dict) -> set:
    return {(c["id"], x if isinstance(x, str) else x["id"]) for c in mapping["clauses"] for x in c.get("controls", [])}


def average(mapping: dict) -> float:
    figures = [c.get("coverage_pct", 0) for c in mapping["clauses"]]
    return round(sum(figures) / len(figures), 1) if figures else 0


def mapping_changes(before: dict, after: dict) -> tuple:
    """(the facts that changed, the words that changed, the sentences that say so)"""
    old, new = ({c["id"]: c for c in m["clauses"]} for m in (before, after))
    facts, says = {}, []
    added, removed = [i for i in new if i not in old], [i for i in old if i not in new]
    if added:
        facts["clauses_added"] = added
    if removed:
        facts["clauses_removed"] = removed
    says.append(came_and_went(added, removed, "clause"))
    was, now = pairs(before), pairs(after)
    if now - was:
        facts["matches_added"] = len(now - was)
    if was - now:
        facts["matches_removed"] = len(was - now)
    says.append(came_and_went(now - was, was - now, "match", "matches", name_them=False))
    moved = [i for i in new if i in old and new[i].get("coverage_pct") != old[i].get("coverage_pct")]
    if moved:
        facts["coverage_changed"] = len(moved)
        says.append(f"{count(len(moved), 'coverage figure')} changed.")
    if average(before) != average(after):
        facts["average_coverage"] = {"from": average(before), "to": average(after)}
        says.append(f"Average coverage {average(after)}%, from {average(before)}%.")
    words = [name for field, name in CLAUSE_PARTS.items()
             if any(new[i].get(field) != old[i].get(field) for i in new if i in old)]
    rest = lambda m: {k: v for k, v in m.items() if k not in ("clauses", "metadata", "$schema", "summary", "framework_number", "weight_scale")}  # noqa: E731
    notes = lambda m: {k: v for k, v in m["metadata"].items() if k not in ("version", "dateModified")}  # noqa: E731
    known = set(CLAUSE_PARTS) | {"id", "controls", "coverage_pct"}
    if any({k: v for k, v in new[i].items() if k not in known} != {k: v for k, v in old[i].items() if k not in known}
           for i in new if i in old):
        words.append("other details")
    if rest(before) != rest(after) or notes(before) != notes(after):
        words.append("notes on the mapping")
    return facts, words, says


def given(**facts) -> dict:
    """The facts that hold something."""
    return {name: value for name, value in facts.items() if value}


def control_changes(before: dict, after: dict) -> tuple:
    old, new = ({c["id"]: c for c in p.get("controls", [])} for p in (before, after))
    added, removed = sorted(set(new) - set(old)), sorted(set(old) - set(new))
    weight = {i: [(c[i].get("emphasis") or "").upper() for c in (old, new)] for i in new if i in old}
    moved = sorted(i for i, (was, now) in weight.items() if was and was != now)
    says = [came_and_went(added, removed, "control")]
    if moved:
        says.append(f"The weight of {count(len(moved), 'control')} changed" + (f" ({listed(moved)})." if len(moved) <= 6 else "."))
    return given(controls_added=added, controls_removed=removed, emphasis_changed=moved), says


def step_changes(before: dict, after: dict) -> tuple:
    old, new = ({f["id"]: f.get("name") or f["id"] for f in p.get("architecture", {}).get("flows", [])} for p in (before, after))
    added, removed = [i for i in new if i not in old], [i for i in old if i not in new]
    if added and not old:
        return given(steps_added=added), [f"Drawn as a map with {count(len(added), 'step')}."]
    if added or removed:
        return given(steps_added=added, steps_removed=removed), [came_and_went(added, removed, "step", names={**old, **new})]
    if list(old) != list(new):
        return given(steps_reordered=True), ["The steps are in a new order."]
    return {}, []


def threat_changes(before: dict, after: dict) -> tuple:
    old, new = ({t["id"]: t.get("name", "") for t in p.get("threats", [])} for p in (before, after))
    added, removed = [i for i in new if i not in old], [i for i in old if i not in new]
    says = came_and_went(added, removed, "threat", names={**old, **new}, name_them=len(added) + len(removed) <= 3)
    return given(threats_added=added, threats_removed=removed), [says]


def catalogue_changes(before: dict, after: dict) -> tuple:
    """(the facts that changed, the words that changed, the sentences that say so), for the threat catalogue"""
    old, new = ({t["id"]: t for t in c["threats"]} for c in (before, after))
    # Version 0.1 numbered the threats without their family. The same threat keeps its place in the comparison
    now = {t["was"]: i for i, t in new.items() if "was" in t and t["was"] in old}
    old = {now.get(i, i): t for i, t in old.items()}
    added, removed = [i for i in new if i not in old], [i for i in old if i not in new]
    both = [i for i in new if i in old]
    renamed = [i for i in both if new[i]["name"] != old[i]["name"]]
    links = [i for i in both if new[i]["sources"] != old[i]["sources"] or new[i].get("osa") != old[i].get("osa")]
    says = [f"{count(len(now), 'threat has', 'threats have')} a new number, with the family in it."] if now else []
    says.append(came_and_went(added, removed, "threat"))
    controls = [i for i in both if new[i].get("controls") != old[i].get("controls")]
    first = controls and not any(t.get("controls") for t in old.values())   # version 0.3 brought them
    if first:
        says.append("The main controls for each threat.")
    for items, one, many in ((renamed, "threat renamed", "threats renamed"), (links, "threat with other links", "threats with other links"),
                             ([] if first else controls, "threat with other controls", "threats with other controls")):
        if items:
            says.append(count(len(items), one, many) + (f" ({listed(items)})." if len(items) <= 6 else "."))
    words = [name for field, name in ENTRY_PARTS.items() if any(new[i][field] != old[i][field] for i in both)]
    about = lambda c: {k: v for k, v in c.items() if k not in ("threats", "figures", "metadata", "retired")}  # noqa: E731
    if about(before) != about(after):
        words.append("notes on the sources")
    return given(threats_added=added, threats_removed=removed, threats_renamed=renamed, threats_renumbered=now, links_changed=links, threat_controls_changed=[] if first else controls), words, says


def status_changes(before: dict, after: dict) -> tuple:
    was, now = (p.get("metadata", {}).get("status") for p in (before, after))
    if was == now or "deprecated" not in (was, now):
        return {}, []
    return given(status=now), ["Retired." if now == "deprecated" else "In use again."]


def pattern_changes(before: dict, after: dict) -> tuple:
    a, b = (flat(what_a_reader_sees(p)) for p in (before, after))
    words = [PARTS.get(k, "other details") for k in list(PARTS) + sorted((set(a) | set(b)) - set(PARTS)) if a.get(k) != b.get(k)]
    # Where a threat strikes, and the steps against it, are drawn on the map. The threat's own words can stay as they were
    old, new = ([{k: v for k, v in threat.items() if k not in ("at", "steps")} for threat in p.get("threats", [])] for p in (a, b))
    if THREATS in words and old == new:
        words[words.index(THREATS)] = PLACES
    facts, says = {}, []
    # A part whose facts have changed is named by them, so it isn't named again as reworded
    for changes, part in ((control_changes, NOTES), (step_changes, MAP), (threat_changes, THREATS), (status_changes, "")):
        found, sentences = changes(before, after)
        facts.update(found)
        says += sentences
        if found:
            words = [w for w in words if w != part]
    return facts, list(dict.fromkeys(words)), says


def flat(pattern: dict) -> dict:
    """A pattern's parts at one level, without the fields this script writes and the ones only a program reads."""
    about = {k: v for k, v in pattern.get("metadata", {}).items() if k in ("reviewers", "contributors", "authors") and v}
    parts = {k: v for k, v in pattern.items() if k not in ("content", "metadata", "$schema", "id", "slug", "url", "diagram", "controlFamilySummary")}
    return {**parts, **pattern.get("content", {}), **about}


def throughout(before: dict, after: dict, parts: int) -> str:
    """How to name a change of wording that touches more parts than a sentence can list."""
    old, new = (Counter(re.findall(r"\w+", json.dumps(flat(p), ensure_ascii=False))) for p in (before, after))
    moved = max(sum((new - old).values()), sum((old - new).values()))
    return f"a few words, in {parts} parts" if moved < 0.05 * sum(old.values()) else "most of the text"


def what_changed(before: dict, after: dict) -> tuple:
    """(facts, says): both empty when a reader would see no change."""
    compare = mapping_changes if is_mapping(after) else catalogue_changes if after["id"] == "threat-catalogue" else pattern_changes
    facts, words, says = compare(before, after)
    says = [s for s in says if s]
    draft = [m.get("metadata", {}).get("status") == "draft" for m in (before, after)]
    if draft == [True, False]:
        who = after["metadata"].get("reviewers") or []
        says.insert(0, f"Reviewed by {listed(who)}, and no longer a draft." if who else "No longer a draft.")
        words = [w for w in words if w != "reviewers"]
        facts["status"] = after["metadata"]["status"]
    if words:
        facts["reworded"] = words
        says.append(("Also changed: " if says else "Changed: ") + (listed(words) if len(words) <= 6 else throughout(before, after, len(words))) + ".")
    return facts, " ".join(says)


def next_version(version: str, after: dict, facts: dict) -> str:
    first, second = map(int, version.split("."))
    if after.get("metadata", {}).get("status") == "draft" and first == 0:
        return f"0.{second + 1}"
    if first == 0 or set(facts) - {"reworded"}:
        return f"{first + 1}.0"
    return f"{first}.{second + 1}"


# ---- The files -------------------------------------------------------------------------------

def git(*words) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *words], capture_output=True, text=True, check=True).stdout


def commit_named(name: str) -> str:
    """The commit a name such as origin/main or HEAD^1 stands for. A name never reaches git as an option."""
    try:
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/^~-]*", name):
            return git("rev-parse", "--verify", "--end-of-options", name + "^{commit}").strip()
    except subprocess.CalledProcessError:
        pass  # git doesn't know it
    raise SystemExit(f"{name}: there is no such commit")


def items_here() -> dict:
    """{number: (path, item)} for the files as they are now."""
    found = {}
    for path in [p for folder in FOLDERS for p in sorted((ROOT / folder).glob("*.json"))] + [ROOT / CATALOGUE]:
        if not path.name.startswith("_"):
            item = json.loads(path.read_text(encoding="utf-8"))
            found[number_of(item)] = (path.relative_to(ROOT).as_posix(), item)
    return found


def items_at(commit: str) -> dict:
    """The same, as a commit has them."""
    names = [n for place in [folder + "/" for folder in FOLDERS] + [CATALOGUE] for n in git("ls-tree", "--name-only", commit, place).splitlines()
             if n.endswith(".json") and not Path(n).name.startswith("_")]
    out = subprocess.run(["git", "-C", str(ROOT), "cat-file", "--batch"], input="\n".join(f"{commit}:{n}" for n in names).encode(),
                         capture_output=True, check=True).stdout
    found, at = {}, 0
    for name in names:
        end = out.index(b"\n", at)
        size = int(out[at:end].split()[2])
        item = json.loads(out[end + 1:end + 1 + size])
        found[number_of(item)] = (name, item)
        at = end + 2 + size
    return found


def ledger_at(commit: str) -> dict:
    try:
        return json.loads(git("show", f"{commit}:data/versions.json"))["items"]
    except subprocess.CalledProcessError:
        return {}


def read_ledger() -> dict:
    return json.loads(LEDGER.read_text(encoding="utf-8"))["items"] if LEDGER.exists() else {}


def retired() -> set:
    """The mappings OSA has withdrawn. They have no file, and their record stays."""
    return {n for n, entry in json.loads(NUMBERS.read_text(encoding="utf-8"))["numbers"].items() if entry.get("retired")}


def write_ledger(items: dict) -> None:
    """One line for each version, so that two changes to different items never touch the same line."""
    lines = ["{", f' "about": {json.dumps(ABOUT, ensure_ascii=False)},', ' "items": {']
    numbers = sorted(items, key=lambda n: (not n.startswith("SP"), n))
    for i, number in enumerate(numbers):
        lines.append(f'  "{number}": [')
        rows = [json.dumps(row, ensure_ascii=False) for row in items[number]]
        lines += [f"   {row}{',' if j < len(rows) - 1 else ''}" for j, row in enumerate(rows)]
        lines.append("  ]" + ("," if i < len(numbers) - 1 else ""))
    LEDGER.write_text("\n".join(lines + [" }", "}"]) + "\n", encoding="utf-8")


def stamp(path: str, version: str, date: str) -> None:
    """Write the version and the date into the file's metadata, and leave the rest of its text as it is."""
    file = ROOT / path
    text = file.read_text(encoding="utf-8")
    item = json.loads(text)
    wanted = {"version": version, "dateModified": date}
    if number_of(item).startswith("SP") and item["metadata"].get("dateModified") != date:
        wanted["release"] = f"{date[2:4]}.{date[5:7]}"
    start = re.search(r'^( *)"metadata": \{\n( *)', text, re.M)
    end = text.index(f"\n{start.group(1)}}}", start.end())
    head, block, tail = text[:start.end()], text[start.end():end], text[end:]
    step = start.group(2)
    for field, value in wanted.items():
        line = re.compile(rf'(^|\n{step})"{field}": "[^"\n]*"')
        if line.search(block):
            block = line.sub(rf'\g<1>"{field}": "{value}"', block, count=1)
        elif field == "dateModified" and is_mapping(item):
            block = re.sub(rf'((?:^|\n{step})"version": "[^"\n]*",)', rf'\g<1>\n{step}"{field}": "{value}",', block, count=1)
        else:
            block = f'"{field}": "{value}",\n{step}{block}'
    item["metadata"].update(wanted)
    if json.loads(head + block + tail) != item:
        raise SystemExit(f"{path}: could not write its version. Put {wanted} in its metadata by hand")
    if head + block + tail != text:
        file.write_text(head + block + tail, encoding="utf-8")


def entry(version: str, date: str, facts: dict, says: str, why: str = "") -> dict:
    return {"version": version, "date": date, "says": says, **({"why": why} if why else {}), **({"changes": facts} if facts else {})}


def expected(before, after: dict, rows: list):
    """The version this item should have, and what its entry should say. None when nothing has changed."""
    if before is None:
        draft = after.get("metadata", {}).get("status") == "draft"
        return ("0.1" if draft else "1.0"), {}, "First published" + (", as a draft." if draft else ".")
    facts, says = what_changed(before, after)
    return (next_version(rows[0]["version"], after, facts), facts, says) if says else None


def update(base: str, reasons: dict) -> list:
    """Write the version of everything that has changed since the base commit. Returns what was written."""
    was, record, here, done = items_at(base), ledger_at(base), items_here(), []
    now, today = read_ledger(), datetime.date.today().isoformat()
    for number, (path, item) in here.items():
        old = was.get(number)
        if old and number not in record:
            continue  # the commit has no record of it yet, so what is here stands
        rows = [dict(r) for r in record.get(number, [])]
        want = expected(old and old[1], item, rows)
        if want is None:
            now[number] = rows
            continue
        version, facts, says = want
        why = reasons.get(number) or next((r.get("why", "") for r in now.get(number, [])[:1] if r["version"] == version), "")
        if rows and "commit" not in rows[0]:
            rows[0].update(commit=git("log", "-1", "--first-parent", "--format=%H", base, "--", old[0]).strip(), file=old[0])
        now[number] = [entry(version, today, facts, says, why)] + rows
        stamp(path, version, today)
        done.append(f"{number} {version}: {says}")
    write_ledger({n: rows for n, rows in now.items() if n in here or n in retired()})
    unknown = sorted(set(reasons) - {d.split()[0] for d in done})
    return done + [f"{n}: nothing has changed, so there is no version to give a reason for" for n in unknown]


def record_faults(item: dict, rows: list) -> list:
    """What is wrong with an item's record, by itself."""
    if not rows:
        return ["has no version yet"]
    faults, about, top = [], item.get("metadata", {}), rows[0]
    if (about.get("version"), about.get("dateModified")) != (top["version"], top["date"]):
        faults.append(f"the file says version {about.get('version')} of {about.get('dateModified')}, "
                      f"and data/versions.json says {top['version']} of {top['date']}")
    order = [tuple(map(int, r["version"].split("."))) for r in rows]
    if order != sorted(set(order), reverse=True):
        faults.append("its versions are not in order, the newest first")
    if any(not (r.get("commit") and r.get("file")) for r in rows[1:]):
        faults.append("an earlier version has no commit and file")
    return faults


def change_faults(before: dict, item: dict, rows: list, old_rows: list) -> list:
    """What is wrong with an item's record, against what the change did to the item."""
    bare, bare_before = ([{k: v for k, v in r.items() if k not in ("commit", "file")} for r in x] for x in (rows, old_rows))
    want, top = expected(before, item, old_rows), rows[0]
    if want is None:
        return [] if bare == bare_before else ["nothing a reader sees has changed, and its versions have"]
    version, facts, says = want
    if top["version"] != version:
        return [f"has changed, so it is version {version}, and the file says {top['version']}. {says.rstrip('.')}"]
    if (top["says"], top.get("changes", {})) != (says, facts):
        return ["data/versions.json doesn't say what changed"]
    return [] if bare[1:] == bare_before else ["the record of its earlier versions has changed"]


def check(base: str) -> list:
    """What is wrong with the versions, compared with the commit this change starts from."""
    here, record, was, old_record = items_here(), read_ledger(), items_at(base), ledger_at(base)
    problems = [f"{n}: in data/versions.json, and there is no such file" for n in sorted(set(record) - set(here) - retired())]
    for number, (_, item) in here.items():
        rows = record.get(number, [])
        faults = record_faults(item, rows)
        if rows and number in old_record:
            faults += change_faults(was[number][1], item, rows, old_record[number])
        problems += [f"{number}: {fault}. {RUN}" for fault in faults]
    return problems


def main() -> int:
    words = sys.argv[1:]
    if words[:1] == ["--check"] and len(words) == 2:
        problems = check(commit_named(words[1]))
        print("\n".join(problems) or f"{len(items_here())} patterns, mappings and the threat catalogue, each with its version")
        return bool(problems)
    base, reasons = "origin/main", {}
    while words:
        if words[0] == "--base" and len(words) > 1:
            base, words = words[1], words[2:]
        elif words[0] == "--why" and len(words) > 2:
            reasons[words[1]], words = words[2], words[3:]
        else:
            sys.exit(__doc__)
    print("\n".join(update(commit_named(base), reasons)) or "Nothing a reader sees has changed since " + base)
    return 0


if __name__ == "__main__":
    sys.exit(main())
