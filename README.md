# Open Security Architecture (OSA) Data

Security architecture patterns, the NIST SP 800-53 Rev 5 controls they use, and mappings from those controls to compliance frameworks. This is the data behind [opensecurityarchitecture.org](https://www.opensecurityarchitecture.org).

## Overview

OSA provides **operational, ready-to-use security architecture patterns** with compliance control mappings. Unlike SABSA (strategic/business-focused) or O-ESA (policy-driven), OSA patterns are practical and implementable.

Each pattern names the controls that matter for a kind of system, says which are critical, and lists the threats each control mitigates. The framework mappings then show which clauses of ISO 27001, PCI DSS, DORA, NIS2 and over a hundred other frameworks those controls answer.

## What's here

- **84 pattern files** in `data/patterns/`: SP-000 to SP-082 and SP-999. SP-000 is the guide to writing a pattern and SP-999 is a rendering test.
- **317 controls** in `data/controls/`: NIST SP 800-53 Rev 5, across 20 families. That is all 300 controls of Release 5.2.0 and the 17 withdrawn ones that OSA's older patterns still name. Each control file lists its clauses in every framework under `compliance_mappings`, and NIST's enhancements of the control under `enhancements`, each with its statement and baselines. Frameworks are mapped to the controls, not to the enhancements. The 17 controls NIST has withdrawn are marked `withdrawn`, with the controls they moved into under `incorporated_into`. NIST's Rev 4 catalogue already lists 15 of them as withdrawn, and Rev 5 withdrew AU-15 and SC-19.
- **133 framework coverage files** in `data/framework-coverage/`. For each clause of a framework: the controls that address it, a coverage estimate, the rationale and the gaps.
- **NIST's own text** in `data/nist/sp800-53-rev5.json`: every control and enhancement of SP 800-53 Release 5.2.0 with its name, statement, discussion, related controls and baselines, built from NIST's published files.
- **MITRE ATT&CK Enterprise** in `data/mitre-attack/`: tactics, techniques, groups, mitigations and detection strategies from MITRE's STIX data, and CTID's mapping of SP 800-53 Rev 5 controls to the techniques they mitigate.
- **The Threat Catalogue** in `data/threat-catalogue.json`: every kind of threat with one permanent number, a plain description, the reason for its entry, and links to MITRE ATT&CK, CAPEC, ATLAS, the BSI's elementary threats and VERIS. It's a draft, open for review. Each source's notice and licence are in the file.
- **Threat intelligence rules** in `data/threat-intelligence/`. They sort the products in CISA's catalogue of exploited vulnerabilities into six kinds of system, name the ATT&CK techniques, controls and patterns for each, and tag ATT&CK groups with the industries MITRE's descriptions name. A workflow counts new CVE records, CISA's entries and leak-site posts each morning, and the reports the Swiss BACS receives each week, and writes the figures to the `threat-data` branch.
- **Policy templates** in `data/templates/policies/`: an information security policy and an acceptable use policy, each statement tagged with its SP 800-53 controls.
- **ArchiMate views** in `data/archimate/`, starting with SP-030, and earlier releases of patterns in `data/patterns/archive/`.
- **An industry profile** in `data/verticals/`: financial services, with its threat profiles.
- **Schemas** in `data/schema/` for patterns, controls, coverage files and the system architecture model (SAM).
- **Two skills for AI agents** in `skills/`. `osa-security-patterns` teaches a coding agent to answer a question from OSA in a few requests. `osa-control-mapping` teaches it to map an organisation's own controls to SP 800-53 and line them up against any framework OSA maps. Claude Code installs both as one plugin, and other agents can use the same files. [Installing the skills](#installing-the-skills) below has the commands.

[CLAUDE.md](CLAUDE.md) documents the data model and the conventions for patterns and diagrams.

## Where the mappings come from

For [ISO/IEC 27701:2025](data/framework-coverage/iso-27701-2025.json), OSA rates the 29 shared controls as a whole. The [SGS tables on pages 8–9](https://www.sgs.com/-/media/sgscorp/documents/corporate/white-papers/sgs-ba-the-key-changes-in-isoiec-27701-2025-en.cdn.en.pdf#page=8) identify each counterpart in ISO/IEC 27002:2022. OSA takes all the NIST pairs from the matching [ISO/IEC 27001:2022 entry](data/framework-coverage/iso-27001-2022.json) and adds the pairs supported by its examples. For the 49 controller and processor controls, each estimate covers one example backed by two public sources. The estimates cannot establish conformity with the standard.

The mappings to ISO/IEC 27001:2022, ISO/IEC 27002:2022 and NIST CSF 2.0 take every pair from crosswalks registered in NIST's catalogue (OLIR). NIST SP 800-171 Rev 3 and the SSDF follow NIST's own references to SP 800-53. The HIPAA Security Rule and NERC CIP take OLIR crosswalks as their base, and the clauses OSA adds beyond them are recorded in the coverage file, under `metadata.crosswalk_check`, and marked on the site.

India's DPDPA, the NIST AI RMF, the EU AI Act, the NCSC CAF, OWASP's Top 10 lists for agentic and LLM applications, HKMA's TM-E-1, BSI's Grundschutz++, the Bank of Thailand's IT risk notification, AICPA's Trust Services Criteria for SOC 2, the CIS Controls v8.1.2 and PCI DSS v4.0.1 were mapped from their official texts by three ratings, and each file records the texts and the method under `metadata.analysis`. The other mappings are OSA's own analysis. Every coverage file gives its rationale and gaps clause by clause, so you can check the reasoning against the framework's own text. Have a qualified assessor confirm a mapping before you rely on it for compliance or audit.

## Using the data

- **Browse**: [patterns](https://www.opensecurityarchitecture.org/patterns/), [controls](https://www.opensecurityarchitecture.org/controls/), [frameworks](https://www.opensecurityarchitecture.org/frameworks/) and the [ATT&CK matrix](https://www.opensecurityarchitecture.org/attack/).
- **API**: a JSON API at `https://www.opensecurityarchitecture.org/api/v1/`. It needs no key. See the [API guide](https://www.opensecurityarchitecture.org/api/), the [explorer](https://www.opensecurityarchitecture.org/api/explorer/) and the [OpenAPI description](https://www.opensecurityarchitecture.org/openapi.yaml).
- **AI agents**: start at [llms.txt](https://www.opensecurityarchitecture.org/llms.txt). Every pattern, control and framework also has a short Markdown card, for example `https://www.opensecurityarchitecture.org/patterns/sp-029.md`.
- **Your own controls**: map them to SP 800-53 with your AI agent, then line them up against any framework OSA maps. See the [guide](https://www.opensecurityarchitecture.org/foundations/map-your-controls/).
- **Files**: clone this repository and read the JSON.

## Layout

```
data/
├── patterns/             # SP-NNN-descriptive-title.json, one per pattern
│   ├── _manifest.json    # index of all patterns
│   └── archive/          # earlier releases of patterns
├── controls/             # AC-01.json and so on, one per control
│   ├── _manifest.json
│   └── _catalog.json
├── framework-coverage/   # one file per framework
├── framework-numbers.json  # the permanent number of each framework, such as FM-001
├── versions.json         # every version of each pattern, each mapping and the threat catalogue, and what it changed
├── threat-catalogue.json # the Threat Catalogue: TH-SE-01 and on, with links to five published catalogues and the main controls
├── nist/                 # SP 800-53 as NIST publishes it, generated
├── mitre-attack/         # ATT&CK Enterprise and CTID's SP 800-53 mapping, generated
├── threat-intelligence/  # rules for the threat figures; the daily figures are on the threat-data branch
├── archimate/            # ArchiMate views of patterns
├── verticals/            # industry profiles
├── templates/            # policy templates
└── schema/               # JSON schemas
docs/                     # the direction for the patterns as one graph
scripts/                  # validation, the NIST sync and the builders for nist/, mitre-attack/ and the threat figures
tests/                    # tests for the builder of the threat figures
skills/                   # skill files for AI agents, and the plugin manifest that lists them
.claude-plugin/           # marketplace file, which offers the skills to Claude Code as a plugin
```

The patterns are one graph, and each pattern is a view onto it. `python3 scripts/pattern_graph.py ask` lists the questions it answers, and `json` prints it as plain nodes and links for any other program. `docs/pattern-graph.md` says where this leads.

The one-off scripts that built the first mappings and diagrams, from January to March 2026, left `scripts/` in October 2026. They are in the history of that folder.

`data/mitre-attack/` holds MITRE ATT&CK Enterprise v20.0 and the Center for Threat-Informed Defense's mapping of SP 800-53 Rev 5 to it, both generated from the published sources by `scripts/build_attack_extract.py`. See its README for what was changed and the licences.

`data/threat-intelligence/` holds the rules behind the website's Cyber Threat Intelligence page. `scripts/build_threat_extract.py` reads the CVE List, CISA's Known Exploited Vulnerabilities Catalog, RansomLook and the weekly reports of the Swiss BACS, and writes daily counts and the figures set against 2023 to 2025 to the `threat-data` branch. See its README for the sources, the method and the terms.

## Validating

```bash
pip install jsonschema
python3 scripts/validate_json.py
python3 -m unittest discover -s tests
```

The same check runs on every pull request that changes the data. It also checks that the plugin manifests agree with the `skills/` folder.

## What we're working on

Our focus is the patterns and their data, for usability, accuracy and coverage. New framework mappings start from a published crosswalk wherever one exists, and we add the frameworks people ask for. We're also making OSA easy for AI agents to use, through short cards, a JSON API and skills. Ideas and requests are welcome as issues.

## Installing the skills

Any tool that reads the Agent Skills format (`SKILL.md`) can use the two skills in `skills/`.

### Claude Code

The plugin is called `open-security-architecture` and holds both skills. Run these two commands in your shell:

```bash
claude plugin marketplace add opensecurityarchitecture/osa-data --sparse .claude-plugin skills
claude plugin install open-security-architecture@opensecurityarchitecture
```

`--sparse` checks out the two folders the plugin needs and leaves the data files out. Start a new session and ask something the skills cover, such as which controls matter most for a card payment system.

Inside a session on Claude Code 2.1.275 or later, one line adds the marketplace and installs the plugin. It clones the whole repository, data included:

```text
/plugin install open-security-architecture --marketplace opensecurityarchitecture/osa-data
```

To get a newer version later, run `claude plugin update open-security-architecture@opensecurityarchitecture`.

### Other tools

The `skills` installer from Vercel Labs copies both skills into the folder your agent reads. It works with Codex, Cursor, OpenCode and many more:

```bash
npx skills add opensecurityarchitecture/osa-data
```

The installer sends skills.sh an anonymous count of each install. Set `DISABLE_TELEMETRY=1` to turn that off.

To install one skill by hand, save its file where your tool looks for skills. For Claude Code, for one user:

```bash
mkdir -p ~/.claude/skills/osa-security-patterns
curl -fsS https://www.opensecurityarchitecture.org/skills/osa-security-patterns/SKILL.md \
  -o ~/.claude/skills/osa-security-patterns/SKILL.md
```

For one project, put it under `.claude/skills/` in that project. Codex reads `~/.agents/skills/`, and `.agents/skills/` in a project. For the other skill, use `osa-control-mapping` in place of `osa-security-patterns`.

### Changing a skill

The site serves each file at `https://www.opensecurityarchitecture.org/skills/{name}/SKILL.md`, so there is one address to give an agent. A change here reaches the site on the next build.

Claude Code keeps the copy a person installed until the plugin's version changes. So raise `version` in `skills/.claude-plugin/plugin.json` with every change to a skill. `python3 scripts/check_skills.py` fails until you do, and prints the digest to record beside it.

## Contributing

Corrections to patterns and mappings are welcome, and so are new patterns and framework mappings. To write a pattern, start with the [Pattern Style Guide](https://www.opensecurityarchitecture.org/patterns/sp-000/), which says what a pattern holds, how to word it and how to send it. Please open an issue first for anything large. To ask for a framework, use the framework request template. Problems with the website can be reported here too.

A new framework mapping needs three things:

1. A coverage file in `data/framework-coverage/` that passes `scripts/validate_json.py`. Use control ids from `data/controls/`, which are SP 800-53 Rev 5 base controls in the form `AC-02`. Where a published crosswalk to SP 800-53 exists, start from it: NIST's catalogue of registered crosswalks (OLIR) lists many. Give the framework the next free number in `data/framework-numbers.json`, and repeat it in the file's `framework_number`.
2. The same mappings on the control side. Every control file gets the framework's key under `compliance_mappings`, holding the clauses that name that control, or an empty list. The two sides must agree.
3. An entry in the website's framework registry. The site's source is not in this repository, so we add that.

Every pattern and mapping has a version. Run `python3 scripts/versions.py` before you commit a change to one, and it writes the new version and what changed. If you'd rather not, send the change as it is and we'll run it.

In the pull request, say what the mapping is based on: a published crosswalk, which you should name, or your own analysis.

Please sign off each commit with `git commit -s`. [CONTRIBUTING.md](CONTRIBUTING.md) says what you agree to with that line. You keep your copyright.

What NIST says about a control (its name, statement, discussion, related controls, baselines and enhancements) comes from `data/nist/sp800-53-rev5.json`. `scripts/sync_nist.py` writes it into the control files and the patterns, and the validator checks that every copy agrees. To correct NIST's text, rebuild the source with `scripts/build_nist_extract.py`.

## Licence

Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0). See [LICENSE](LICENSE).
