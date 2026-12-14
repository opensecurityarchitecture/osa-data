# Threat intelligence, as OSA uses it

OSA counts three public signals each day and sets the latest weeks against 2023 to 2025. The signals are new CVE records, the entries CISA adds to its catalogue of exploited vulnerabilities, and posts on ransomware leak sites. The website's Cyber Threat Intelligence page reads the figures and points from each to controls and patterns.

## What is where

This folder is on `main` and holds what people decide. Change it by pull request.

- `exposure-classes.json` holds six kinds of system, the keywords that sort a product of CISA's catalogue into one of them, and the ATT&CK techniques, SP 800-53 controls and patterns OSA points to for each.
- `sector-rules.json` holds the industries, the keywords that find them in MITRE's descriptions of ATT&CK groups, and the patterns and frameworks OSA points to for each.
- `group-sectors.json` lists the groups those keywords find, each with the words that matched. `python3 scripts/build_threat_extract.py groups` writes it, so change the keywords and run the script.
- `country-facts.json` holds what national authorities publish about incidents, for the countries OSA has checked a source for. Each figure names its source, the page and the day OSA checked it.
- `README-threat-data.md` is the note the daily run puts on the data branch.

The two rule files and the country facts carry a `review` field. They are a proposal until a founder has reviewed them.

The `threat-data` branch holds what the daily run counts. A workflow writes it each morning, and nobody edits it.

- `series.json` has a count for every day since 1 January 2023, for each series.
- `signals.json` has the latest windows, the reference values for 2023 to 2025 and a status for each figure.
- `leak-groups.json` has the day each leak-site group first posted, under a hash of the group's name.

`data/schema/threat-signals.schema.json`, `threat-series.schema.json` and `threat-leak-groups.schema.json` describe the three files.

The daily figures have a branch of their own for two reasons. Every commit on `main` counts as a new version of the published skills in a plugin directory, and a commit a day would send it a version a day. And the workflow that reads other people's data then never writes to `main`.

## Sources

| Source | What OSA counts | Terms |
|---|---|---|
| [CVE List](https://github.com/CVEProject/cvelistV5), the CVE Program's records | Published records by the day of publication. Rejected records are left out | [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse) |
| [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Entries by the day CISA added them, the days CISA allows until the due date, and its forensic triage flag | CC0 1.0 |
| [RansomLook](https://www.ransomlook.io/) | Leak-site posts by the day the tracker found them, and the day each group first posted | CC BY 4.0 |
| [MITRE ATT&CK](https://attack.mitre.org/) Enterprise, as `data/mitre-attack/` holds it | Group ids, and single words of MITRE's descriptions that name an industry | MITRE's licence, in `group-sectors.json` |
| [NCSC Annual Review 2026](https://www.ncsc.gov.uk/sites/default/files/2026-11/ncsc-annual-review-2026.pdf), United Kingdom | Three figures of the incident management team and one sentence, in `country-facts.json` | Open Government Licence |

The CVE Program's terms say: "MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy." Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation.

Leak-site figures come from RansomLook, which publishes its data under CC BY 4.0.

## How the figures are made

- A window is the last 28 full days in UTC. The reference is the same count over every run of 28 days inside 2023 to 2025, which gives 1,069 windows. The kinds of system use 90 days, because single kinds have few entries.
- A status says where the latest window stands. `above_max` is over every reference window, `above` is over the 75th percentile, `below` is under the 25th, and `within` is between them.
- The percentiles use linear interpolation between ranks.
- A rule sorts each entry of CISA's catalogue by the name of its vendor and product. The rules are tried in order and the first match decides. An entry that matches none counts as `other`, and `signals.json` says how many there are.
- A leak-site post counts as coming from a young group when that group's first post was less than 180 days earlier. `leak_posts_established` is the count without those posts, set against the same count for 2023 to 2025.
- A source that fails keeps its last figures and is marked `stale` with the day it first failed. The run fails when a source has been stale for three days, or when a source's figures for 2023 to 2025 differ from the last run's by more than 2%.

## What the script keeps and what it drops

The script keeps numbers, dates and ids from fixed lists. It drops every free text it reads. A leak-site post's title names an organisation that criminals claim as a victim, and no title, description or link reaches the files. Group names stay out as well: a group appears as the first 16 hex digits of the SHA-256 of its name.

The job that publishes the files tests them against the schemas, refuses any text with markup in it, and works the figures out again from the daily counts.

## How to run it

```bash
# the daily run: read the sources, fall back on the last run for a source that fails
python3 scripts/build_threat_extract.py collect --out out --previous previous

# test the three files of a run
python3 scripts/build_threat_extract.py check out

# after a change to sector-rules.json (needs MITRE's data: python3 scripts/build_attack_extract.py --fetch)
python3 scripts/build_threat_extract.py groups

# the tests, which read recorded answers and never the web
python3 -m unittest discover -s tests -v
```

Each folder named on the command line has to lie inside the folder the script is run from. The script reads and writes nowhere else, so a wrong argument cannot send it to another part of the machine.

The first run reads every leak-site post back to 2021, which takes about three minutes. A daily run reads the last 35 days. The CVE Program's daily file is about 700 MB, and `--cve-cache DIR` keeps it between runs on your own machine.

A change to a schema makes the next run set the last run's files aside and read everything again.

## What to keep in mind

- A leak-site post is a claim by a criminal group. The count is an upper bound on confirmed incidents.
- RansomLook follows more sites today than in 2023, so part of the rise in posts is the tracker's own growth. When it starts to follow a site, that site's older posts all arrive on one day.
- The CVE count measures how much there is to assess. The catalogue count measures what CISA has confirmed as exploited. Neither counts attacks.
- CISA's deadlines bind US federal civilian agencies. They changed with the directive of 10 June 2026, so due dates before and after that day follow different rules.
- A product that fits two kinds of system goes to the first rule that matches.
- A group listed for an industry has targeted it at some time. The list leaves open who is active today.
