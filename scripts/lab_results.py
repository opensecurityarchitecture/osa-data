#!/usr/bin/env python3
"""
Copy a lab's last run from osa-labs into data/labs, for the pattern's page on the site.

    python3 scripts/lab_results.py <path to osa-labs> SP-059

The file keeps the date, the pattern's version, the counts and, for each step, whether it was tested in full,
in part or not at all. A step that waits for something says what. It also lists the lab's scenarios: the name to
play one by, its title and what goes wrong in it.
"""

import json
import sys
from pathlib import Path

DATA = Path(__file__).parent.parent / "data"
RESULTS = ("in full", "in part", "not tested")


def pattern_of(number: str) -> dict:
    return json.loads(next((DATA / "patterns").glob(f"{number}-*.json")).read_text(encoding="utf-8"))


def faults(lab: dict, pattern: dict, versions: list) -> list:
    """What stops a run from standing on the pattern's page."""
    problems = []
    steps, tried = [f["id"] for f in pattern["architecture"]["flows"]], [s["id"] for s in lab["steps"]]
    if tried != steps:
        problems.append(f"the lab's steps are not the pattern's: {sorted(set(tried) ^ set(steps)) or 'the order differs'}")
    if lab["passed"] != lab["checks"]:
        problems.append(f"{lab['checks'] - lab['passed']} checks fail")
    if lab["version"] not in [v["version"] for v in versions]:
        problems.append(f"the pattern has no version {lab['version']}")
    for step in lab["steps"]:
        if step["tested"] not in RESULTS:
            problems.append(f"step {step['id']}: \"{step['tested']}\" is not a result")
        if (step["tested"] == "in full") == bool(step.get("waits")):
            problems.append(f"step {step['id']}: say what is left to test when the result isn't \"in full\", and only then")
    return problems


def scenarios(lab: Path) -> list:
    """What can go wrong in a lab, from the playbook of each scenario's event or attack."""
    found = []
    for folder in sorted((lab / "scenarios").iterdir()):
        side = next(f for f in (folder / "event.json", folder / "attack.json") if f.exists())
        playbook = json.loads(side.read_text(encoding="utf-8"))
        found.append({"name": folder.name, "title": playbook["name"].rsplit(": the ", 1)[0], "says": playbook["description"]})
    return found


def main() -> int:
    labs, number = Path(sys.argv[1]), sys.argv[2]
    run, pattern = json.loads((labs / "labs" / number / "results.json").read_text(encoding="utf-8")), pattern_of(number)
    lab = {
        "pattern": number, "version": pattern["metadata"]["version"], "date": run["when"], "checks": run["checks"], "passed": run["passed"],
        **json.loads((labs / "labs" / number / "about.json").read_text(encoding="utf-8")),
        "steps": [{"id": s["id"], "tested": s["tested"], **({"waits": s["waits"]} if s["tested"] != "in full" else {})} for s in run["steps"]],
        "scenarios": scenarios(labs / "labs" / number),
    }
    problems = faults(lab, pattern, json.loads((DATA / "versions.json").read_text(encoding="utf-8"))["items"][number])
    if problems:
        print("\n".join(f"  {number}: {p}" for p in problems))
        return 1
    (DATA / "labs").mkdir(exist_ok=True)
    (DATA / "labs" / f"{number}.json").write_text(json.dumps(lab, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"data/labs/{number}.json: {lab['passed']} of {lab['checks']} checks passed on {lab['date']}, on version {lab['version']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
