#!/usr/bin/env python3
"""
Validate JSON files against their schemas.
"""

import json
import re
import sys
from pathlib import Path

try:
    import jsonschema
    HAS_JSONSCHEMA = True
except ImportError:
    HAS_JSONSCHEMA = False
    print("Warning: jsonschema not installed, skipping schema validation")

DATA_DIR = Path(__file__).parent.parent / "data"
MANIFEST = "_manifest.json"


def validate_json_syntax(filepath: Path) -> bool:
    """Validate JSON syntax."""
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            json.load(f)
        return True
    except json.JSONDecodeError as e:
        print(f"  FAIL: {filepath.name} - JSON syntax error: {e}")
        return False


def validate_against_schema(data: dict, schema: dict, filepath: Path) -> bool:
    """Validate data against JSON schema."""
    if not HAS_JSONSCHEMA:
        return True

    try:
        jsonschema.validate(data, schema)
        return True
    except jsonschema.ValidationError as e:
        print(f"  FAIL: {filepath.name} - Schema validation error: {e.message}")
        return False


def load_schema(schema_path: Path) -> dict:
    """Load a JSON schema file."""
    with open(schema_path, 'r', encoding='utf-8') as f:
        return json.load(f)


def number_faults(register: dict, coverage: dict) -> list:
    """Each framework has one permanent number. `register` is `numbers` in data/framework-numbers.json,
    `coverage` gives the framework_id and framework_number of each coverage file."""
    problems = []
    expected = [f"FM-{n:03d}" for n in range(1, len(register) + 1)]
    if list(register) != expected:
        odd = next((f"{have} where {want} belongs" for have, want in zip(register, expected) if have != want), "")
        problems.append(f"framework-numbers.json: the numbers must run from FM-001 in order, with none left out ({odd})")
    holders, before = {}, ""
    for number, entry in register.items():
        framework = entry.get("framework_id")
        added = str(entry.get("added", ""))
        if not re.fullmatch(r"20\d\d-[01]\d-[0-3]\d", added):
            problems.append(f"framework-numbers.json: {number} needs `added`, the day OSA first published the mapping, such as 2026-12-26")
        elif added < before:
            problems.append(f"framework-numbers.json: {number} was added on {added}, before the number ahead of it ({before})")
        else:
            before = added
        if framework in holders:
            problems.append(f"framework-numbers.json: {framework} has two numbers, {holders[framework]} and {number}")
        holders[framework] = number
        if entry.get("retired"):
            if framework in coverage:
                problems.append(f"framework-numbers.json: {number} is retired, but {framework} has a coverage file")
            missing = [field for field in ("name", "replaced_by", "note") if not entry.get(field)]
            if missing:
                problems.append(f"framework-numbers.json: {number} is retired and needs {', '.join(missing)}")
            elif register.get(entry["replaced_by"], {"retired": True}).get("retired"):
                problems.append(f"framework-numbers.json: {number} is replaced by {entry['replaced_by']}, which is not a number in use")
        elif framework not in coverage:
            problems.append(f"framework-numbers.json: {number} is for {framework}, which has no coverage file. "
                            f"If OSA has retired the mapping, keep the number and give it `retired`, `name`, `replaced_by` and `note`")
    for framework, number in coverage.items():
        if framework not in holders:
            problems.append(f"{framework}: no number in framework-numbers.json. The next free one is FM-{len(register) + 1:03d}")
        elif holders[framework] != number:
            problems.append(f"{framework}: its coverage file says {number}, framework-numbers.json says {holders[framework]}")
    return problems


def consistency_checks() -> list:
    """Things written in two places must agree. Each check here caught a real slip
    (1 November 2026): a pattern title that differed from the manifest's, manifest
    and description counts that no longer matched the control list, and mappings
    whose coverage file and control files gave different answers."""
    problems = []

    # Patterns against the pattern manifest, and the counts their descriptions state
    stated_count = re.compile(r'(?<![\d-])(\d+) NIST (?:SP )?800-53 controls')
    manifest = json.load(open(DATA_DIR / "patterns" / MANIFEST, encoding="utf-8"))
    for entry in manifest.get("patterns", []):
        path = DATA_DIR / "patterns" / entry["file"]
        if not path.exists():
            problems.append(f"{entry['id']}: manifest names {entry['file']}, which does not exist")
            continue
        pattern = json.load(open(path, encoding="utf-8"))
        listed = len(pattern.get("controls", []))
        if pattern.get("title") != entry.get("title"):
            problems.append(f"{entry['id']}: title {pattern.get('title')!r} differs from the manifest's {entry.get('title')!r}")
        if entry.get("controls") != listed:
            problems.append(f"{entry['id']}: the manifest says {entry.get('controls')} controls, the pattern lists {listed}")
        meta = pattern.get("metadata", {})
        if ("deprecated" in (meta.get("status"), entry.get("status")) and meta.get("status") != entry.get("status")) or meta.get("supersededBy") != entry.get("supersededBy"):
            problems.append(f"{entry['id']}: the manifest and the pattern disagree on whether it is deprecated, or on what replaces it")
        for found in stated_count.finditer(pattern.get("description", "")):
            if int(found.group(1)) != listed:
                problems.append(f"{entry['id']}: the description says {found.group(0)!r}, the pattern lists {listed}")

    # relatedPatternNames are copies of the related patterns' titles, in the same order
    titles = {}
    for entry in manifest.get("patterns", []):
        path = DATA_DIR / "patterns" / entry["file"]
        if path.exists():
            titles[entry["id"]] = json.load(open(path, encoding="utf-8")).get("title")
    for entry in manifest.get("patterns", []):
        path = DATA_DIR / "patterns" / entry["file"]
        if not path.exists():
            continue
        pattern = json.load(open(path, encoding="utf-8"))
        ids, names = pattern.get("relatedPatterns", []), pattern.get("relatedPatternNames", [])
        if len(ids) != len(names):
            problems.append(f"{entry['id']}: {len(ids)} relatedPatterns but {len(names)} relatedPatternNames")
            continue
        for rid, name in zip(ids, names):
            if rid not in titles:
                problems.append(f"{entry['id']}: related pattern {rid} is not in the manifest")
            elif name != titles[rid]:
                problems.append(f"{entry['id']}: names {rid} {name!r}; its title is {titles[rid]!r}")

    # Quality fields (quality dimensions deck, November 2026): the catalogue ids, building
    # blocks and threat ids they name exist. The schema checks their form, this their targets.
    attack_ids = {t["id"] for t in json.load(open(DATA_DIR / "mitre-attack" / "enterprise-attack.json", encoding="utf-8")).get("techniques", [])}
    for entry in manifest.get("patterns", []):
        path = DATA_DIR / "patterns" / entry["file"]
        if not path.exists():
            continue
        pattern = json.load(open(path, encoding="utf-8"))
        threat_ids = {t.get("id") for t in pattern.get("threats", [])}
        for threat in pattern.get("threats", []):
            for ref in threat.get("catalogueRefs", []):
                if ref.get("catalogue") == "mitre-attack" and ref.get("id") not in attack_ids:
                    problems.append(f"{entry['id']}: threat {threat.get('id')} names ATT&CK {ref.get('id')}, which is not in enterprise-attack.json")
        for pre in pattern.get("content", {}).get("preconditions", []):
            if pre.get("pattern") and pre["pattern"] not in titles:
                problems.append(f"{entry['id']}: a precondition names building block {pre['pattern']}, which is not in the manifest")
            if pre.get("pattern") == entry["id"]:
                problems.append(f"{entry['id']}: a precondition names the pattern itself as its building block")
            for tid in pre.get("removesThreats", []):
                if tid not in threat_ids:
                    problems.append(f"{entry['id']}: a precondition removes threat {tid}, which the pattern does not list")

    # Each framework's permanent number: in its coverage file and in the register
    numbered = [json.load(open(p, encoding="utf-8")) for p in sorted((DATA_DIR / "framework-coverage").glob("*.json"))]
    problems += number_faults(json.load(open(DATA_DIR / "framework-numbers.json", encoding="utf-8"))["numbers"],
                              {c.get("framework_id"): c.get("framework_number") for c in numbered})

    # Each mapping: the coverage file's pairs and the control files' pairs are the same
    control_manifest = json.load(open(DATA_DIR / "controls" / MANIFEST, encoding="utf-8"))
    mappings = {}
    for entry in control_manifest.get("controls", []):
        control = json.load(open(DATA_DIR / "controls" / entry["file"], encoding="utf-8"))
        mappings[entry["id"]] = control.get("compliance_mappings", {})
    for path in sorted((DATA_DIR / "framework-coverage").glob("*.json")):
        coverage = json.load(open(path, encoding="utf-8"))
        framework = coverage.get("framework_id")
        problems += [f"{path.name}: {fault}" for fault in heading_faults(coverage)]
        if not framework:
            problems.append(f"{path.name}: no framework_id")
            continue
        coverage_pairs = {(cid, clause["id"]) for clause in coverage.get("clauses", []) for cid in clause.get("controls", [])}
        unknown = sorted({cid for cid, _ in coverage_pairs if cid not in mappings})
        if unknown:
            problems.append(f"{path.name}: names controls that are not in the catalogue: {', '.join(unknown)}")
        control_pairs = {(cid, clause) for cid, cm in mappings.items() for clause in cm.get(framework, [])}
        only_coverage, only_controls = coverage_pairs - control_pairs, control_pairs - coverage_pairs
        if only_coverage or only_controls:
            sample = ", ".join(f"{c} {cl}" for c, cl in sorted(only_coverage | only_controls)[:4])
            problems.append(f"{path.name}: {len(only_coverage)} pairs only in the coverage file and {len(only_controls)} "
                            f"only in the control files (such as {sample}); write the control side from the coverage "
                            f"file, as the add-framework-mapping skill shows")
    return problems


def threat_form(path: Path, schema_name: str):
    """A threat intelligence file and what is wrong with its form. Both validators run: the
    small one the publishing job uses, and jsonschema where it is installed."""
    import build_threat_extract as threat
    doc = json.load(open(path, encoding="utf-8"))
    schema = json.load(open(DATA_DIR / "schema" / schema_name, encoding="utf-8"))
    found = [f"{path.name}: {e}" for e in threat.validate(doc, schema)]
    if HAS_JSONSCHEMA:
        theirs = sorted(jsonschema.Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path))
        if bool(theirs) != bool(found):
            found.append(f"{path.name}: the small validator and jsonschema disagree ({len(found)} and {len(theirs)} errors)")
        found += [f"{path.name}: {e.message}" for e in theirs[:5]]
    return doc, found


def keyword_problems(where: str, words: list) -> list:
    """Keywords that are not regular expressions."""
    problems = []
    for word in words:
        try:
            re.compile(word, re.I)
        except re.error as e:
            problems.append(f"{where}: the keyword {word!r} is not a regular expression ({e})")
    return problems


def threat_names() -> dict:
    """The techniques, groups, controls, patterns and frameworks a rule file may name, and
    the controls CTID's mapping joins to each technique."""
    def load(*parts):
        return json.load(open(DATA_DIR.joinpath(*parts), encoding="utf-8"))
    attack = load("mitre-attack", "enterprise-attack.json")
    mapped = {}
    for pair in load("mitre-attack", "sp800-53-to-attack.json")["pairs"]:
        mapped.setdefault(pair["technique"], set()).add(pair["control"])
    return {
        "attack_version": attack["source"]["version"],
        "techniques": {t["id"] for t in attack["techniques"]},
        "groups": {g["id"] for g in attack["groups"]},
        "mapped": mapped,
        "controls": {c["id"] for c in load("controls", MANIFEST)["controls"]},
        "patterns": {p["id"] for p in load("patterns", MANIFEST)["patterns"]},
        "frameworks": {json.load(open(p, encoding="utf-8")).get("framework_id") for p in (DATA_DIR / "framework-coverage").glob("*.json")},
    }


def exposure_problems(exposure: dict, names: dict) -> list:
    """Kinds of system that name something that does not exist, or a control CTID's mapping
    joins to none of the kind's techniques."""
    problems = []
    for cls in exposure["classes"]:
        where = f"exposure-classes.json, {cls['id']}"
        reach = set().union(*(names["mapped"].get(t, set()) for t in cls["techniques"]))
        problems += [f"{where}: technique {t} is not in enterprise-attack.json" for t in cls["techniques"] if t not in names["techniques"]]
        problems += [f"{where}: control {c} is not in the catalogue" for c in cls["controls"] if c not in names["controls"]]
        problems += [f"{where}: CTID's mapping joins control {c} to none of {', '.join(cls['techniques'])}"
                     for c in cls["controls"] if c in names["controls"] and c not in reach]
        problems += [f"{where}: pattern {p} is not in the manifest" for p in cls["patterns"] if p not in names["patterns"]]
        if not any(r["class"] == cls["id"] for r in exposure["rules"]):
            problems.append(f"{where}: no rule sorts a product into it")
    for i, rule in enumerate(exposure["rules"]):
        problems += keyword_problems(f"exposure-classes.json, rule {i + 1}", rule["keywords"])
    return problems


def sector_problems(sectors: dict, names: dict) -> list:
    """Industries that name a pattern or a framework that does not exist."""
    problems = []
    for sector in sectors["sectors"]:
        where = f"sector-rules.json, {sector['id']}"
        problems += keyword_problems(where, sector["keywords"])
        problems += [f"{where}: pattern {p} is not in the manifest" for p in sector["patterns"] if p not in names["patterns"]]
        problems += [f"{where}: framework {f} has no coverage file" for f in sector["frameworks"] if f not in names["frameworks"]]
    for entry in sectors["framework_sectors"]:
        problems += [f"sector-rules.json, framework_sectors {entry['sector']}: framework {f} has no coverage file"
                     for f in entry["frameworks"] if f not in names["frameworks"]]
    return problems


def country_problems(countries: dict) -> list:
    """Countries listed twice, and figures without a source."""
    problems = []
    codes = [c["code"] for c in countries["countries"]]
    if len(codes) != len(set(codes)):
        problems.append("country-facts.json: a country is listed twice")
    problems += [f"country-facts.json, {c['code']}: figures need a source and a period"
                 for c in countries["countries"] if c["figures"] and not (c["source"] and c["period"])]
    return problems


def group_sector_problems(tagged: dict, sectors: dict, names: dict) -> list:
    """A group file that no longer follows the industry rules or the ATT&CK extract."""
    rebuild = "Run: python3 scripts/build_threat_extract.py groups"
    problems = []
    if [(s["id"], s["name"]) for s in tagged["sectors"]] != [(s["id"], s["name"]) for s in sectors["sectors"]]:
        problems.append(f"group-sectors.json: its industries are not those of sector-rules.json. {rebuild}")
    if tagged["source"]["version"] != names["attack_version"]:
        problems.append(f"group-sectors.json: built from ATT&CK {tagged['source']['version']}, and enterprise-attack.json "
                        f"is {names['attack_version']}. {rebuild}")
    for sector in tagged["sectors"]:
        problems += [f"group-sectors.json, {sector['id']}: group {g['id']} is not in enterprise-attack.json"
                     for g in sector["groups"] if g["id"] not in names["groups"]]
    return problems


def threat_checks() -> list:
    """The threat intelligence rule files: their form, and that every technique, control,
    pattern, framework and group they name exists. A control is listed for a kind of
    system only where CTID's mapping joins it to one of that kind's techniques."""
    folder = DATA_DIR / "threat-intelligence"
    exposure, problems = threat_form(folder / "exposure-classes.json", "threat-exposure-classes.schema.json")
    sectors, found = threat_form(folder / "sector-rules.json", "threat-sector-rules.schema.json")
    problems += found
    countries, found = threat_form(folder / "country-facts.json", "threat-country-facts.schema.json")
    problems += found
    bacs, found = threat_form(folder / "bacs-categories.json", "threat-bacs-categories.schema.json")
    problems += found
    categories = bacs.get("attack", []) + bacs.get("other", [])
    problems += [f"bacs-categories.json: the category {c!r} is listed twice" for c in sorted(set(categories)) if categories.count(c) > 1]
    expected = Path(__file__).parent.parent / "tests" / "threat_extract" / "expected-signals.json"
    if expected.exists():
        problems += threat_form(expected, "threat-signals.schema.json")[1]
    if problems:
        return problems
    names = threat_names()
    tagged = json.load(open(folder / "group-sectors.json", encoding="utf-8"))
    return (exposure_problems(exposure, names) + sector_problems(sectors, names) + country_problems(countries)
            + group_sector_problems(tagged, sectors, names))


def summary_faults(coverage: dict) -> list:
    """Where a coverage file's summary differs from what its own clauses give."""
    figures = [clause.get("coverage_pct", 0) for clause in coverage["clauses"]]
    want = {"total_clauses": len(figures)}
    for level, band in coverage["weight_scale"].items():
        want[f"{level}_count"] = sum(band["min"] <= figure <= band["max"] for figure in figures)
    summary = coverage["summary"]
    faults = [f"summary.{key} is {summary[key]}, and its clauses give {count}" for key, count in want.items() if summary[key] != count]
    average = sum(figures) / len(figures)
    if abs(summary["average_coverage"] - average) > 0.051:
        faults.append(f"summary.average_coverage is {summary['average_coverage']}, and its clauses give {average:.1f}")
    return faults


# The fields a clause may name its part in, in the order the website reads them (FIELDS in its src/lib/clause-sections.mjs)
PART_FIELDS = ("section", "domain", "objective", "measure")


def under(number: str, key: str) -> bool:
    """Whether a clause number sits under a heading's key: A.5.1 under A.5, and A.51 not."""
    if not number.startswith(key):
        return False
    following = number[len(key):len(key) + 1]
    return not following or not re.match(r"[0-9]" if key[-1].isdigit() else r"[A-Za-z]", following)


def heading_faults(coverage: dict) -> list:
    """Where a file's headings (metadata.clause_group_titles) and its clauses disagree. The website shows
    a framework's sections only when every clause falls under one."""
    titles = coverage.get("metadata", {}).get("clause_group_titles")
    if titles is None:
        return []
    keys = sorted(titles, key=len, reverse=True)
    homeless, used = [], set()
    for clause in coverage["clauses"]:
        numbers = [str(n) for n in (*(clause.get(f) for f in PART_FIELDS), clause["id"], re.sub(r"^[A-Za-z]+\.?\s+", "", clause["id"])) if n]
        # A heading may name a chapter whose sections have headings too, so each one above the clause counts as used
        found = [k for n in numbers for k in keys if under(n, k)]
        used.update(found)
        if not found:
            homeless.append(clause["id"])
    faults = []
    if homeless:
        faults.append(f"clause_group_titles has no heading for {len(homeless)} clauses, such as {', '.join(homeless[:4])}")
    empty = [k for k in titles if k not in used]
    if empty:
        faults.append(f"clause_group_titles names {', '.join(empty)}, and no clause sits there")
    return faults


def main():
    """Validate all JSON files."""
    print("Validating OSA JSON data files\n")

    errors = 0
    validated = 0

    # Load schemas
    pattern_schema = None
    control_schema = None

    pattern_schema_path = DATA_DIR / "schema" / "pattern.schema.json"
    control_schema_path = DATA_DIR / "schema" / "control.schema.json"

    if pattern_schema_path.exists():
        pattern_schema = load_schema(pattern_schema_path)
    if control_schema_path.exists():
        control_schema = load_schema(control_schema_path)

    # Validate patterns
    print("Patterns:")
    patterns_dir = DATA_DIR / "patterns"
    for filepath in sorted(patterns_dir.glob("*.json")):
        if filepath.name.startswith('_'):
            continue

        if not validate_json_syntax(filepath):
            errors += 1
            continue

        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)

        if pattern_schema and HAS_JSONSCHEMA:
            if not validate_against_schema(data, pattern_schema, filepath):
                errors += 1
                continue

        validated += 1
        print(f"  OK: {filepath.name}")

    # Validate controls
    print("\nControls:")
    controls_dir = DATA_DIR / "controls"
    for filepath in sorted(controls_dir.glob("*.json")):
        if filepath.name.startswith('_'):
            continue

        if not validate_json_syntax(filepath):
            errors += 1
            continue

        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)

        if control_schema and HAS_JSONSCHEMA:
            if not validate_against_schema(data, control_schema, filepath):
                errors += 1
                continue

        validated += 1
        print(f"  OK: {filepath.name}")

    # What NIST says about a control is written in one place, data/nist/, and
    # copied into the control files, the control manifest and the patterns.
    # sync_nist.py keeps the copies in step. Here it only reports.
    if (DATA_DIR / "nist" / "sp800-53-rev5.json").exists():
        sys.path.insert(0, str(Path(__file__).parent))
        import sync_nist
        print("\nNIST SP 800-53 (" + ", ".join(sync_nist.MANAGED) + "):")
        differences = sync_nist.sync(write=False) + sync_nist.MISSING
        for line in differences:
            print(f"  FAIL: {line}")
        if differences:
            print("  Run: python3 scripts/sync_nist.py")
        else:
            print("  OK: control files, manifest and patterns agree with data/nist/sp800-53-rev5.json")
        errors += len(differences)

    # Validate framework-coverage files
    fc_dir = DATA_DIR / "framework-coverage"
    fc_schema_path = DATA_DIR / "schema" / "framework-coverage.schema.json"
    if fc_dir.exists() and fc_schema_path.exists():
        fc_schema = load_schema(fc_schema_path)
        print("\nFramework Coverage:")
        for filepath in sorted(fc_dir.glob("*.json")):
            if not validate_json_syntax(filepath):
                errors += 1
                continue
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if HAS_JSONSCHEMA:
                if not validate_against_schema(data, fc_schema, filepath):
                    errors += 1
                    continue
            wrong = summary_faults(data)
            if wrong:
                print(f"  FAIL: {filepath.name}: {'; '.join(wrong)}")
                errors += 1
                continue
            validated += 1
            print(f"  OK: {filepath.name} ({len(data.get('clauses', []))} clauses, {data.get('summary', {}).get('average_coverage', 0)}%)")

    # Threat intelligence: the rule files and what they name. The daily figures
    # live on the threat-data branch and are tested by the job that writes them.
    if (DATA_DIR / "threat-intelligence").exists():
        sys.path.insert(0, str(Path(__file__).parent))
        print("\nThreat intelligence:")
        problems = threat_checks()
        for line in problems:
            print(f"  FAIL: {line}")
        if not problems:
            print("  OK: the rule files have the right form, and every technique, control, pattern, framework and group they name exists")
        validated += 4
        errors += len(problems)

    # Patterns against their manifest, and each mapping's two sides
    if errors == 0:
        print("\nConsistency:")
        problems = consistency_checks()
        for line in problems:
            print(f"  FAIL: {line}")
        if not problems:
            print("  OK: patterns match their manifest, every framework has its number, and every mapping's coverage file matches the control files")
        errors += len(problems)

    # What a pattern has to meet beyond its form. The gaps older patterns still
    # have are listed in scripts/pattern_open_items.json, which only gets shorter.
    if errors == 0:
        sys.path.insert(0, str(Path(__file__).parent))
        import check_patterns
        print("\nPattern rules:")
        problems = check_patterns.check()
        for line in problems:
            print(f"  FAIL: {line}")
        if not problems:
            print(f"  OK: no new gaps. {check_patterns.summary()}")
        errors += len(problems)

    # The published skills are listed in the plugin manifest and the marketplace
    # file. check_skills.py finds where the three disagree.
    sys.path.insert(0, str(Path(__file__).parent))
    import check_skills
    print("\nSkills and plugin manifests:")
    problems = check_skills.check()
    for line in problems:
        print(f"  FAIL: {line}")
    if not problems:
        print("  OK: the skills, the plugin manifest, the marketplace file and skills/README.md agree")
    errors += len(problems)

    # Summary
    print(f"\nValidation complete: {validated} files OK, {errors} errors")

    if errors > 0:
        sys.exit(1)


if __name__ == '__main__':
    main()
