#!/usr/bin/env python3
"""
Check the published skills against the plugin manifests that list them.

The skills in skills/ are written once. Two manifests list them for Claude
Code: the plugin manifest (skills/.claude-plugin/plugin.json) and the
marketplace file (.claude-plugin/marketplace.json). This check fails when the
skills, the manifests and skills/README.md stop agreeing on a name, a
description, a version or a count.

A Claude Code user keeps the copy they installed until the plugin's version
changes. So the manifest records a digest of the skill files, and a change to
a skill fails here until the version is raised and the digest is updated.

Run it alone (python3 scripts/check_skills.py) or through validate_json.py.
It needs the standard library only.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
SKILLS_DIR = ROOT / "skills"
PLUGIN_MANIFEST = SKILLS_DIR / ".claude-plugin" / "plugin.json"
MARKETPLACE = ROOT / ".claude-plugin" / "marketplace.json"
README = SKILLS_DIR / "README.md"
# The repository's README carries the install commands. Anthropic's plugin directory
# refuses install steps, commands and most web addresses inside a plugin's files.
REPO_README = ROOT / "README.md"
MAINTAINER_SKILLS_DIR = ROOT / ".claude" / "skills"

# The marketplace entry points at this folder, which holds the plugin manifest
PLUGIN_SOURCE = "./skills"

# Agent Skills specification (agentskills.io/specification)
SKILL_FIELDS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
NAME = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
MAX_NAME, MAX_DESCRIPTION = 64, 1024

VERSION = re.compile(r"^\d+\.\d+\.\d+$")
FRAMEWORK_COUNT = re.compile(r"(\d+) (?:compliance )?frameworks")
SYSTEM_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}


def read_frontmatter(path: Path) -> dict:
    """The YAML between the two '---' lines at the top of a SKILL.md, read with
    the standard library. It reads 'key: value' lines and one level of nesting,
    which is all a skill here uses, and refuses anything else."""
    lines = path.read_text(encoding="utf-8").split("\n")
    if lines[0].strip() != "---":
        raise ValueError("no frontmatter: the file must start with '---'")
    try:
        end = next(i for i, line in enumerate(lines[1:], 1) if line.strip() == "---")
    except StopIteration:
        raise ValueError("the frontmatter has no closing '---'")
    fields, parent = {}, None
    for line in lines[1:end]:
        if not line.strip():
            continue
        found = re.match(r"^( *)([A-Za-z][\w-]*):(?:\s+(.*))?$", line)
        if not found:
            raise ValueError(f"frontmatter line the check cannot read: {line!r}")
        indent, key, value = found.group(1), found.group(2), (found.group(3) or "").strip()
        if value[:1] in ("|", ">", "[", "{", "&", "*"):
            raise ValueError(f"frontmatter value the check cannot read: {line!r}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not indent:
            parent = key if not value else None
            fields[key] = {} if not value else value
        elif parent:
            fields[parent][key] = value
        else:
            raise ValueError(f"frontmatter line the check cannot read: {line!r}")
    return fields


def skills_digest(skill_dirs: list) -> str:
    """One SHA-256 over every file of the published skills: each file's path
    from skills/, then its bytes, in path order."""
    digest = hashlib.sha256()
    files = sorted(
        (path.relative_to(SKILLS_DIR).as_posix(), path)
        for skill in skill_dirs
        for path in skill.rglob("*")
        if path.is_file() and path.name not in SYSTEM_FILES
    )
    for name, path in files:
        digest.update(name.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def load_json(path: Path, problems: list):
    shown = path.relative_to(ROOT).as_posix()
    if not path.exists():
        problems.append(f"{shown} is missing")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        problems.append(f"{shown}: JSON syntax error: {e}")
        return None


def check_skill(skill: Path, problems: list):
    """One published skill against the Agent Skills specification."""
    shown = skill.relative_to(ROOT).as_posix()
    try:
        fields = read_frontmatter(skill / "SKILL.md")
    except ValueError as e:
        problems.append(f"{shown}/SKILL.md: {e}")
        return
    unknown = sorted(set(fields) - SKILL_FIELDS)
    if unknown:
        problems.append(f"{shown}/SKILL.md: frontmatter fields outside the Agent Skills specification: {', '.join(unknown)}")
    name, description = fields.get("name"), fields.get("description")
    if not isinstance(name, str) or not NAME.match(name) or len(name) > MAX_NAME:
        problems.append(f"{shown}/SKILL.md: name {name!r} must be lowercase letters, digits and single hyphens, {MAX_NAME} characters at most")
    elif name != skill.name:
        problems.append(f"{shown}/SKILL.md: name {name!r} differs from its folder, {skill.name!r}")
    if not isinstance(description, str) or not description:
        problems.append(f"{shown}/SKILL.md: no description")
    elif len(description) > MAX_DESCRIPTION:
        problems.append(f"{shown}/SKILL.md: the description has {len(description)} characters, {MAX_DESCRIPTION} at most")


def check() -> list:
    """Every disagreement between the skills, the two manifests and the README."""
    problems = []

    # The published skills: every folder in skills/ that is not hidden
    published = sorted(d for d in SKILLS_DIR.iterdir() if d.is_dir() and not d.name.startswith("."))
    for skill in list(published):
        if not (skill / "SKILL.md").is_file():
            problems.append(f"skills/{skill.name} has no SKILL.md")
            published.remove(skill)
            continue
        check_skill(skill, problems)
    for path in SKILLS_DIR.rglob("*"):
        if path.name in SYSTEM_FILES:
            problems.append(f"{path.relative_to(ROOT).as_posix()}: remove this system file, which plugin directories refuse")
        if path.is_symlink():
            problems.append(f"{path.relative_to(ROOT).as_posix()}: a symbolic link, which plugin directories refuse")

    # The plugin manifest lists each published skill, and no other
    plugin = load_json(PLUGIN_MANIFEST, problems)
    marketplace = load_json(MARKETPLACE, problems)
    if plugin is None or marketplace is None:
        return problems
    shown = PLUGIN_MANIFEST.relative_to(ROOT).as_posix()
    plugin_name, version = plugin.get("name"), plugin.get("version")
    if not isinstance(plugin_name, str) or not NAME.match(plugin_name) or len(plugin_name) > MAX_NAME:
        problems.append(f"{shown}: name {plugin_name!r} must be lowercase letters, digits and single hyphens, {MAX_NAME} characters at most")
    if not isinstance(version, str) or not VERSION.match(version):
        problems.append(f"{shown}: version {version!r} must look like 1.2.3")
    for field in ("description", "license"):
        if not isinstance(plugin.get(field), str) or not plugin[field]:
            problems.append(f"{shown}: no {field}")
    if not isinstance(plugin.get("author"), dict) or not plugin["author"].get("name"):
        problems.append(f"{shown}: no author name")
    listed = plugin.get("skills")
    if not isinstance(listed, list) or not all(isinstance(p, str) and p.startswith("./") for p in listed):
        problems.append(f"{shown}: skills must be a list of paths that start with './', one for each skill folder")
        listed = []
    listed_names = [p[2:].strip("/") for p in listed]
    for name in sorted(set(listed_names) - {d.name for d in published}):
        problems.append(f"{shown}: lists the skill ./{name}, and skills/{name}/SKILL.md does not exist")
    for name in sorted({d.name for d in published} - set(listed_names)):
        problems.append(f"{shown}: skills/{name} is not in its skills list, so the plugin leaves that skill out")
    if len(listed_names) != len(set(listed_names)):
        problems.append(f"{shown}: a skill is listed twice")

    # A change to a skill needs a new version, or Claude Code keeps the old copy
    recorded = (plugin.get("metadata") or {}).get("skills_sha256")
    actual = skills_digest(published)
    if recorded != actual:
        problems.append(
            f"{shown}: the skill files differ from the ones version {version} was recorded for. "
            f"Raise version, then set metadata.skills_sha256 to {actual}"
        )

    # The marketplace file offers that plugin, under the same name and description
    shown_m = MARKETPLACE.relative_to(ROOT).as_posix()
    if not isinstance(marketplace.get("name"), str) or not re.match(r"^[a-z0-9][a-z0-9.-]*$", marketplace["name"]):
        problems.append(f"{shown_m}: name {marketplace.get('name')!r} must be lowercase letters, digits, dots and hyphens")
    if not isinstance(marketplace.get("owner"), dict) or not marketplace["owner"].get("name"):
        problems.append(f"{shown_m}: no owner name")
    entries = marketplace.get("plugins") if isinstance(marketplace.get("plugins"), list) else []
    entry = next((e for e in entries if isinstance(e, dict) and e.get("source") == PLUGIN_SOURCE), None)
    if entry is None:
        problems.append(f"{shown_m}: no plugin entry with the source {PLUGIN_SOURCE!r}")
    else:
        if entry.get("name") != plugin_name:
            problems.append(f"{shown_m}: the entry is named {entry.get('name')!r}, the plugin manifest says {plugin_name!r}")
        if "description" in entry and entry["description"] != plugin.get("description"):
            problems.append(f"{shown_m}: the entry's description differs from the plugin manifest's")
        if "version" in entry and entry["version"] != version:
            problems.append(f"{shown_m}: the entry says version {entry['version']!r}, the plugin manifest says {version!r}")
        if "skills" in entry:
            problems.append(f"{shown_m}: list the skills in the plugin manifest only; Claude Code adds an entry's list to the manifest's")

    # The licence is the repository's own
    licence_line = (ROOT / "LICENSE").read_text(encoding="utf-8").split("\n")[0]
    if plugin.get("license") and plugin["license"].replace("-", " ") not in licence_line.replace("-", " "):
        problems.append(f"{shown}: license {plugin['license']!r} is not the repository's, which is {licence_line!r}")

    # A count of frameworks stated in a manifest or the README is one the skills state
    stated = set()
    for skill in published:
        stated.update(FRAMEWORK_COUNT.findall((skill / "SKILL.md").read_text(encoding="utf-8")))
    readme = README.read_text(encoding="utf-8") if README.exists() else ""
    texts = {
        shown: plugin.get("description") or "",
        shown_m: " ".join([marketplace.get("description") or ""] + [e.get("description") or "" for e in entries if isinstance(e, dict)]),
        "skills/README.md": readme,
    }
    for where, text in texts.items():
        for count in sorted(set(FRAMEWORK_COUNT.findall(text)) - stated):
            problems.append(f"{where}: says {count} frameworks, the skills say {' and '.join(sorted(stated)) or 'no number'}")

    # The plugin's README names each skill, and the repository's README gives the line that installs the plugin
    if not readme:
        problems.append("skills/README.md is missing: it is the plugin's README")
    else:
        for skill in published:
            if skill.name not in readme:
                problems.append(f"skills/README.md does not mention {skill.name}")
    install = f"plugin install {plugin_name}@{marketplace.get('name')}"
    repo_readme = REPO_README.read_text(encoding="utf-8") if REPO_README.exists() else ""
    if install not in repo_readme:
        problems.append(f"README.md has no install line: {install}")
    if "plugin install" in readme:
        problems.append("skills/README.md gives install steps: keep them in the repository's README, since the plugin directory refuses them inside a plugin")

    # Maintainer skills stay out of installers that read every skills folder in a repository
    if MAINTAINER_SKILLS_DIR.is_dir():
        for skill_file in sorted(MAINTAINER_SKILLS_DIR.glob("*/SKILL.md")):
            shown_s = skill_file.relative_to(ROOT).as_posix()
            try:
                metadata = read_frontmatter(skill_file).get("metadata")
            except ValueError as e:
                problems.append(f"{shown_s}: {e}")
                continue
            if not isinstance(metadata, dict) or metadata.get("internal") not in ("true", "1"):
                problems.append(f"{shown_s}: add 'metadata:' with 'internal: \"true\"' to its frontmatter, so that skill installers offer the published skills only")

    return problems


def main():
    print("Skills and plugin manifests:")
    problems = check()
    for line in problems:
        print(f"  FAIL: {line}")
    if problems:
        sys.exit(1)
    print("  OK: the skills, the plugin manifest, the marketplace file and skills/README.md agree")


if __name__ == "__main__":
    main()
