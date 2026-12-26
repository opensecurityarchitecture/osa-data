#!/usr/bin/env python3
"""Give every pattern and framework mapping a version, and record what each version changed.

Run it before you commit a change to a pattern or a mapping:

    python3 scripts/versions.py                          compares with origin/main and writes the versions
    python3 scripts/versions.py --why SP-069 "Why it changed, in a sentence."
    python3 scripts/versions.py --check <commit>         what CI runs: fails when a version is missing or wrong

A version has two numbers. The first goes up when the facts change: a pattern's controls,
steps or threats, or a mapping's clauses, matches or coverage figures. The second goes up
when anything else a reader sees has changed. A draft stays at 0.x, and becomes 1.0 when it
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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_patterns import what_a_reader_sees  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LEDGER = ROOT / "data" / "versions.json"
NUMBERS = ROOT / "data" / "framework-numbers.json"
FOLDERS = ("data/patterns", "data/framework-coverage")
ABOUT = (
    "Every version of every pattern (SP) and framework mapping (FM), the newest first. The first number goes up when the "
    "facts change: a pattern's controls, steps or threats, or a mapping's clauses, matches or coverage figures. The second "
    "goes up when anything else a reader sees changes. A draft is 0.x. `says` is what changed, `changes` is the same for a "
    "program, and `why` is the reason where somebody gave one. An earlier version has the `commit` and the `file` that hold it. "
    "The record of changes before 27 December 2026 was worked out from this repository's history. There a pattern has one version "
    "for each edition. A mapping has the version its file carried, and the second number for any later change. "
    "scripts/versions.py writes this file."
)
# The parts of a pattern, as its page names them
PARTS = {
    "title": "title", "description": "description", "references": "references", "examples": "examples",
    "relatedPatterns": "related patterns", "architecture": "map and steps", "threats": "wording of the threats",
    "controls": "notes on the controls", "keyControlAreas": "key control areas", "tradeOffs": "trade-offs",
    "assumptions": "assumptions", "typicalChallenges": "typical challenges", "indications": "when to use it",
    "contraIndications": "when not to use it", "threatResistance": "resistance against threats",
    "preconditions": "preconditions", "reviewers": "reviewers", "contributors": "contributors", "authors": "authors",
}
CLAUSE_PARTS = {"title": "titles", "rationale": "reasons", "gaps": "gaps", "section": "headings"}


def number_of(item: dict) -> str:
    """SP-026 for a pattern, FM-028 for a mapping."""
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
    return facts, words, [s for s in says if s]


def pattern_changes(before: dict, after: dict) -> tuple:
    facts, says = {}, []
    old, new = ({c["id"]: c for c in p.get("controls", [])} for p in (before, after))
    added, removed = sorted(set(new) - set(old)), sorted(set(old) - set(new))
    if added:
        facts["controls_added"] = added
    if removed:
        facts["controls_removed"] = removed
    says.append(came_and_went(added, removed, "control"))
    weight = lambda c: (c.get("emphasis") or "").upper()  # noqa: E731
    moved = sorted(i for i in new if i in old and weight(new[i]) != weight(old[i]) and weight(old[i]))
    if moved:
        facts["emphasis_changed"] = moved
        says.append(f"The weight of {count(len(moved), 'control')} changed" + (f" ({listed(moved)})." if len(moved) <= 6 else "."))
    steps = [{f["id"]: f.get("name") or f["id"] for f in p.get("architecture", {}).get("flows", [])} for p in (before, after)]
    added, removed = [i for i in steps[1] if i not in steps[0]], [i for i in steps[0] if i not in steps[1]]
    if added and not steps[0]:
        facts["steps_added"] = added
        says.append(f"Drawn as a map with {count(len(added), 'step')}.")
    elif added or removed:
        facts.update({k: v for k, v in (("steps_added", added), ("steps_removed", removed)) if v})
        says.append(came_and_went(added, removed, "step", names={**steps[0], **steps[1]}))
    elif list(steps[0]) != list(steps[1]):
        facts["steps_reordered"] = True
        says.append("The steps are in a new order.")
    old, new = ({t["id"]: t.get("name", "") for t in p.get("threats", [])} for p in (before, after))
    added, removed = [i for i in new if i not in old], [i for i in old if i not in new]
    facts.update({k: v for k, v in (("threats_added", added), ("threats_removed", removed)) if v})
    says.append(came_and_went(added, removed, "threat", names={**old, **new}, name_them=len(added) + len(removed) <= 3))
    states = [p.get("metadata", {}).get("status") for p in (before, after)]
    if states[0] != states[1] and "deprecated" in states:
        facts["status"] = states[1]
        says.append("Retired." if states[1] == "deprecated" else "In use again.")
    a, b = (flat(what_a_reader_sees(p)) for p in (before, after))
    words = [PARTS.get(k, "other details") for k in list(PARTS) + sorted((set(a) | set(b)) - set(PARTS)) if a.get(k) != b.get(k)]
    if any(k.startswith("steps") for k in facts) and "map and steps" in words:
        words.remove("map and steps")
    if any(k.startswith("threats") for k in facts) and "wording of the threats" in words:
        words.remove("wording of the threats")
    if any(k.startswith(("controls", "emphasis")) for k in facts) and "notes on the controls" in words:
        words.remove("notes on the controls")
    return facts, list(dict.fromkeys(words)), [s for s in says if s]


def flat(pattern: dict) -> dict:
    """A pattern's parts at one level, without the fields this script writes and the ones only a program reads."""
    about = {k: v for k, v in pattern.get("metadata", {}).items() if k in ("reviewers", "contributors", "authors") and v}
    parts = {k: v for k, v in pattern.items() if k not in ("content", "metadata", "$schema", "id", "slug", "url", "diagram", "controlFamilySummary")}
    return {**parts, **pattern.get("content", {}), **about}


def what_changed(before: dict, after: dict) -> tuple:
    """(facts, says): both empty when a reader would see no change."""
    facts, words, says = (mapping_changes if is_mapping(after) else pattern_changes)(before, after)
    draft = [m.get("metadata", {}).get("status") == "draft" for m in (before, after)]
    if draft == [True, False]:
        who = after["metadata"].get("reviewers") or []
        says.insert(0, f"Reviewed by {listed(who)}, and no longer a draft." if who else "No longer a draft.")
        words = [w for w in words if w != "reviewers"]
        facts["status"] = after["metadata"]["status"]
    if words:
        facts["reworded"] = words
        says.append(("Also changed: " if says else "Changed: ") + (listed(words) if len(words) <= 6 else "most of the text") + ".")
    return facts, " ".join(says)


def next_version(version: str, before: dict, after: dict, facts: dict) -> str:
    first, second = map(int, version.split("."))
    if after.get("metadata", {}).get("status") == "draft" and first == 0:
        return f"0.{second + 1}"
    if first == 0 or set(facts) - {"reworded"}:
        return f"{first + 1}.0"
    return f"{first}.{second + 1}"


# ---- The files -------------------------------------------------------------------------------

def git(*words) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *words], capture_output=True, text=True, check=True).stdout


def items_here() -> dict:
    """{number: (path, item)} for the files as they are now."""
    found = {}
    for folder in FOLDERS:
        for path in sorted((ROOT / folder).glob("*.json")):
            if not path.name.startswith("_"):
                item = json.loads(path.read_text(encoding="utf-8"))
                found[number_of(item)] = (path.relative_to(ROOT).as_posix(), item)
    return found


def items_at(commit: str) -> dict:
    """The same, as a commit has them."""
    names = [n for folder in FOLDERS for n in git("ls-tree", "--name-only", commit, folder + "/").splitlines()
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
    numbers = sorted(items, key=lambda n: (n[:2] != "SP", n))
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
    if not is_mapping(item) and item["metadata"].get("dateModified") != date:
        wanted["release"] = f"{date[2:4]}.{date[5:7]}"
    start = re.search(r'^( *)"metadata": \{\n( *)', text, re.M)
    end = text.index(f"\n{start.group(1)}}}", start.end())
    head, block, tail = text[:start.end()], text[start.end():end], text[end:]
    step = start.group(2)
    for field, value in wanted.items():
        line = re.compile(rf'(^|\n{step})"{field}": "[^"\n]*"')
        if line.search(block):
            block = line.sub(lambda m: f'{m.group(1)}"{field}": "{value}"', block, count=1)
        elif field == "dateModified" and is_mapping(item):
            block = re.sub(rf'((?:^|\n{step})"version": "[^"\n]*",)', lambda m: f'{m.group(1)}\n{step}"{field}": "{value}",', block, count=1)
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
    return (next_version(rows[0]["version"], before, after, facts), facts, says) if says else None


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


def check(base: str) -> list:
    """What is wrong with the versions, compared with the commit this change starts from."""
    here, record, was, old_record = items_here(), read_ledger(), items_at(base), ledger_at(base)
    run = "Run python3 scripts/versions.py"
    problems = [f"{n}: in data/versions.json, and there is no such file" for n in sorted(set(record) - set(here) - retired())]
    for number, (path, item) in here.items():
        rows, about = record.get(number, []), item.get("metadata", {})
        if not rows:
            problems.append(f"{number}: has no version yet. {run}")
            continue
        top = rows[0]
        if (about.get("version"), about.get("dateModified")) != (top["version"], top["date"]):
            problems.append(f"{number}: the file says version {about.get('version')} of {about.get('dateModified')}, "
                            f"and data/versions.json says {top['version']} of {top['date']}. {run}")
        order = [tuple(map(int, r["version"].split("."))) for r in rows]
        if order != sorted(set(order), reverse=True):
            problems.append(f"{number}: its versions are not in order, the newest first")
        if any(not (r.get("commit") and r.get("file")) for r in rows[1:]):
            problems.append(f"{number}: an earlier version has no commit and file. {run}")
        before = old_record.get(number)
        if before is None:
            continue
        want = expected(was[number][1], item, before)
        bare = [{k: v for k, v in r.items() if k not in ("commit", "file")} for r in rows]
        bare_before = [{k: v for k, v in r.items() if k not in ("commit", "file")} for r in before]
        if want is None:
            if bare != bare_before:
                problems.append(f"{number}: nothing a reader sees has changed, and its versions have. {run}")
            continue
        version, facts, says = want
        if top["version"] != version:
            problems.append(f"{number}: has changed, so it is version {version}, and the file says {top['version']}. {says} {run}")
        elif (top["says"], top.get("changes", {})) != (says, facts):
            problems.append(f"{number}: data/versions.json doesn't say what changed. {run}")
        elif bare[1:] != bare_before:
            problems.append(f"{number}: the record of its earlier versions has changed. {run}")
    return problems


def main() -> int:
    words = sys.argv[1:]
    if words[:1] == ["--check"] and len(words) == 2:
        problems = check(words[1])
        print("\n".join(problems) or f"{len(items_here())} patterns and mappings, each with its version")
        return bool(problems)
    base, reasons = "origin/main", {}
    while words:
        if words[0] == "--base" and len(words) > 1:
            base, words = words[1], words[2:]
        elif words[0] == "--why" and len(words) > 2:
            reasons[words[1]], words = words[2], words[3:]
        else:
            sys.exit(__doc__)
    print("\n".join(update(base, reasons)) or "Nothing a reader sees has changed since " + base)
    return 0


if __name__ == "__main__":
    sys.exit(main())
