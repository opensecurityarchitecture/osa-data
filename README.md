# OSA threat data

This branch holds the figures behind the Cyber Threat Intelligence page of [Open Security Architecture](https://www.opensecurityarchitecture.org/). A workflow writes it each morning. Nobody edits it, and it never merges into `main`.

- `series.json` has a count for every day since 1 January 2023: new CVE records, the entries CISA added to its catalogue of exploited vulnerabilities, and leak-site posts. It also has the reports the Swiss Federal Office for Cybersecurity (BACS) received each week, counted on the week's last day.
- `signals.json` has the latest windows, the reference values for 2023 to 2025 and a status for each figure. The Swiss figures stand against 2024 to 2025.
- `leak-groups.json` has the day each leak-site group first posted, under a hash of the group's name.

The script, the rules, the schemas and the method are on `main`: `scripts/build_threat_extract.py`, `data/threat-intelligence/` and `data/schema/threat-*.schema.json`. Anyone can run the script and get the same figures from the same sources.

## Sources and terms

- CVE List, the CVE Program's records. MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy. Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark and the CVE logo is a registered trademark of The MITRE Corporation.
- CISA Known Exploited Vulnerabilities Catalog, published under CC0 1.0.
- RansomLook, which publishes its data under CC BY 4.0. The leak-site figures here are counts made from it.
- The Swiss Federal Office for Cybersecurity (BACS). The Swiss figures here are counts made from the file behind the charts on its page of current figures. The terms of use of the Swiss federal authorities apply to the BACS's data.

OSA's own work in these files is under CC BY-SA 4.0, as the rest of this repository.

## What the leak-site figures are

A leak-site post is a claim by a criminal group, and the count is an upper bound on confirmed incidents. The files hold counts and dates. They name no organisation and no group, and they link to no leak site.
