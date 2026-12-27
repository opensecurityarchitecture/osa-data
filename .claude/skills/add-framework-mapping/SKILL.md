---
name: add-framework-mapping
description: Add or rebuild an OSA framework mapping to NIST SP 800-53 in osa-data. Start from a published crosswalk where one exists, otherwise map from the official text by three ratings; write the coverage file and the control files' clauses; register the framework on the website. Use when a founder asks for a new framework, or to check or rebuild an existing mapping.
metadata:
  internal: "true"
---

# Add a framework mapping

A framework mapping has two sides that must agree. The coverage file, `data/framework-coverage/{slug}.json`, gives each clause its controls, coverage and rationale. Each control file carries the framework's id under `compliance_mappings`, with the clauses that name the control, or an empty list. The website also needs the framework's entry in osa-website's `content/frameworks.json`.

Work on a branch in git worktrees of your own, one per repository, since other builders may be at work in the same repositories. Commit or push only when asked. osa-data is public, and the permission system may refuse a push to it even where a similar push went through. If it does, stop and report it: a founder then pushes or says yes to a retry. Keep notes of the method and each decision as you go: `data/CLAUDE.md`, "Framework mappings", says what is recorded where.

## 1. Pin down the framework

Agree with the founder:

- the id (`^[a-z][a-z0-9_]+$`, such as `eu_ai_act`), the slug (`eu-ai-act`), the name, publisher, version and region;
- the number: the next one free in `data/framework-numbers.json`. Add the framework there with `added`, the day it goes live, and put the same number in `framework_number` in its coverage file. A second edition with a page of its own, beside the first, takes a number of its own. A new edition that replaces the old one on the same page keeps the number;
- the official text, in the version in force, from the publisher. For EU law use `https://publications.europa.eu/resource/celex/<CELEX>`, because EUR-Lex refuses automated fetches. Where the publisher gives the text out only through a form or a login, a founder downloads it: leave such forms to the founders;
- the clause level, which is the level at which the framework is applied: articles, paragraphs or subcategories. CIS is applied by its safeguards. The BSI's IT-Grundschutz Compendium is applied by its modules, each rated on its basic and standard requirements together. The NHS toolkit is applied by its outcomes for large bodies and by its evidence items for everyone else, with the categories each is for in `kind`. SOC 2 is applied by its criteria, each read with its points of focus. Grundschutz++ is applied by its base requirements, with their enhancements folded in. C5:2026 is applied by its 168 criteria, with their optional additional criteria folded in the same way, BOT's IT risk notification by the items of its attachments plus the sections that bind in their own right, and the CBN's framework by its numbered and lettered items, with a section's opening sentence as a clause only where it sets a duty of its own. Singapore's Cyber Trust mark is applied by its numbered statements, each with its extra text for cloud, OT and AI, and the statements that say a domain is not assessed are left out. Bank Negara Malaysia's RMiT is applied by its numbered paragraphs and the numbered items of its appendices, each with its lettered list, and marked as a standard or as guidance. South Africa's Joint Standards 1 and 2 are applied by their lowest numbered items, read with the words that introduce them, the MAS TRM Guidelines by their numbered paragraphs, each with its list and footnotes, NIS2, DORA and the Cyber Resilience Act by their paragraphs, split into lettered points where the points are duties of their own, NIS2's Implementing Regulation 2024/2690 by the numbered points of its annex, DORA's Delegated Regulation 2024/1774 by its paragraphs, RBI's Directions for payment operators by their lettered items, Bangladesh Bank's framework by its numbered items, each with its list, the Japan FSA's guidelines by their measures, marked fundamental or recommended, Nigeria's framework for communications by its coded standards and the rows of its annexures, with the tiers it prints, and the Bank of Ghana's directive by its paragraphs, where consecutive paragraphs on one topic make one clause. China's laws and Korea's standards are applied by article, split where an article's items or paragraphs are duties of their own, MLPS 2.0 by its control points, each with its lettered items, and GB/T 39204 by its lettered items. The Philippines' Appendix 75 is applied by the paragraphs under its numbered headings and the rows of its table of threats, and Taiwan's cybersecurity law by its paragraphs, the tasks it sets at Level A and the control measures of its baseline, each at the High level in full. Brazil's LGPD, CMN Resolution 4893, Peru's SBS Resolution 504-2021 and Mexico's circular for banks are applied by article or numbered paragraph, split into items where each item is a duty on its own topic. Paragraphs that only describe a subject are left out;
- for the texts rebuilt on 24 December 2026, the level each file's `metadata.edition` and `metadata.clause_titles_note` give. Four are worth knowing before you start another: a regulation is split to the lettered point only where the points are duties of their own (GDPR, MiCA, Solvency II). A standard whose short controls run on one topic takes them in runs, with ids such as `IG1-2` (Qatar's NIA). A maturity model takes one clause per requirement, with its levels in `kind`, and repeats the pairs where the same sentence is printed under a second strategy (the Essential Eight). A text without numbers of its own takes numbers made by OSA, and the file says so (the Essential Eight, the FDA's guidance);
- the licences, below.

Where the publisher's versions in two languages differ, rate from one and compare the other with it, sub-criterion by sub-criterion. Two agents shared the work for C5:2026, whose English version 1.0.2 trailed the German 1.1.1. They found 31 small differences, none of which changed a control. Record the version used and the differences in `metadata.edition`.

### Licences

OSA's data is CC BY-SA 4.0. The licence of the framework's text settles what the coverage file may quote, and the licence of a mapping settles whether OSA may publish pairs taken from it. Quote a title only where the licence or the law allows it, and record the credit (step 4). Under a licence with no derivatives, or for non-commercial use only, keep the publisher's ids and facts and write everything else in OSA's own words. The cases so far:

- CIS Controls: CC BY-NC-ND 4.0. The file keeps CIS's safeguard numbers and implementation groups, with OSA's own titles and pairs. CIS's mapping to SP 800-53 carries the same licence, so without CIS's permission OSA rates the safeguards itself.
- HKMA: its terms allow its text to be reproduced unchanged and for non-commercial use, so the titles are OSA's own.
- The Secure Controls Framework: CC BY-ND 4.0 with an end-user licence agreement. Keep pairs derived from it out of OSA's data.
- BSI Grundschutz++: CC BY-SA 4.0, so the file quotes BSI's titles as `title_de`, with the credit.
- BSI C5:2026: CC BY-ND 4.0. As for CIS, the file keeps BSI's criterion and sub-criterion ids, with OSA's own titles, rationale and gaps.
- Def Stan 05-138 Issue 4: Crown copyright, "Copying Only as Agreed with DStan", which overrides the Open Government Licence of the GOV.UK page that serves it. As for C5, the file keeps the MoD's control ids and each control's levels, with OSA's own titles, rationale and gaps. Each title shares at most three words in a row with the MoD's short name. The MoD's mapping spreadsheet carries the Open Government Licence v3.0, and OSA used it for a private cross-check only.
- NCA's ECC-2 and CCC-2: marked Public and TLP White, which allows sharing, with no licence for reuse stated. As for C5, the files keep NCA's control and subcontrol ids and the CCC's levels, with OSA's own titles, rationale and gaps. The Arabic text is the binding one, and OSA rated NCA's English text.
- RBI's 2026 Directions, for commercial banks and for payment operators: RBI's website lets its text be reproduced unchanged and with credit, which leaves out changed versions. The files keep RBI's paragraph numbers, with OSA's own titles, rationale and gaps.
- CERT-In's Directions: CERT-In's website asks for permission before its text is reproduced. The file keeps the numbers of the directions, with OSA's own titles, rationale and gaps.
- Bank Negara Malaysia's RMiT and South Africa's Joint Standards 1 and 2: the publishers keep the copyright, and South Africa's asks for written consent before its content is reproduced. The files keep the paragraph and item numbers, with OSA's own titles, rationale and gaps.
- EU law: the texts may be reused with credit to the source. OSA still writes its own titles, rationale and gaps. Look for a correction and a consolidated text before you rate: the correction to Regulation 2024/1774 changes one reference.
- Bangladesh Bank's 2026 framework: no licence for reuse is stated. The file keeps its numbers, with OSA's own titles, rationale and gaps.
- The Japan FSA's guidelines: the FSA's website lets its content be reused with credit under Japan's Public Data License 1.0. OSA rated the FSA's provisional English translation, and the Japanese text is the original.
- China's laws, regulations and other official documents: Article 5 of its Copyright Law leaves them and their official translations outside copyright. OSA rated the Chinese text, or the National People's Congress's English for the Data Security Law and PIPL, and read the Chinese beside it. Its national standards (GB/T 22239-2019, GB/T 39204-2022) are under copyright: the files keep the numbers, with OSA's own titles, rationale and gaps. The text layer of those PDFs is scrambled, so read the pages as pictures.
- Brazil's LGPD and CMN Resolution 4893: Brazil's copyright law (Law 9,610/1998, Article 8, IV) leaves laws, regulations and other official acts outside copyright. Peru's SBS Resolution 504-2021 and Mexico's circular for banks: the gazettes state no terms for reuse. The files keep the article numbers, with OSA's own words. The raters read the Portuguese or Spanish with OSA's own translation under it.
- The Philippines' Appendix 75 (Bangko Sentral ng Pilipinas) and Taiwan's Cyber Security Management Act with its Regulations: no licence for reuse is stated. The files keep the section and article numbers, with OSA's own titles, rationale and gaps. Taiwan's Chinese text prevails over the official English that OSA rated.
- Korea's standards for the safety of personal information: the law site states no terms for reuse. The files keep the article numbers, with OSA's own words.
- Nigeria's cyber resilience framework for communications (NCC) and the Bank of Ghana's 2026 directive: no licence for reuse is stated. The files keep their codes and paragraph numbers, with OSA's own titles, rationale and gaps.
- The MAS TRM Guidelines: no licence for reuse is stated in the document. The file keeps MAS's paragraph numbers, with OSA's own titles, rationale and gaps. MAS's website refuses scripts, so ask a founder to download the PDF.
- Singapore's Cyber Trust and Cyber Essentials marks: the terms of the agency's website ask for written permission before its text is reproduced. The files keep the clause numbers and tiers, with OSA's own titles, rationale and gaps.
- The CBN's 2024 framework for banks in Nigeria: no licence for reuse is stated. As for C5, the file keeps the CBN's section and item numbers, with OSA's own titles, rationale and gaps.
- Egypt's EG-FinCSF v2.0 (Central Bank of Egypt): on the bank's public site since December 2026, with no licence for reuse stated. The file keeps the bank's control numbers, with OSA's own titles, rationale and gaps. The bank's own table to SP 800-53 (its Appendix A) is a cross-check only: the file gives the figures and the reasons for the differences, and leaves the table's pairs out (Russell, 27 December 2026).
- Canada's ITSP.10.033: Canada.ca allows copying for non-commercial use only. The file keeps the Cyber Centre's control numbers and NIST's control names, with OSA's own rationale and gaps.
- The Bank of Thailand's notification: under section 7 of Thailand's Copyright Act B.E. 2537, a state body's notification is not a copyright work, so the file quotes its Thai titles as `title_th`.
- ISO/IEC 42001:2023: ISO sells the text, and OSA has worked without it. The raters had the 38 Annex A titles and the AI RMF outcomes NIST pairs with each one, from NIST's crosswalk to the final draft, which is a US government work. The file keeps the standard's control numbers, with OSA's own titles, rationale and gaps, and `nist_ai_rmf` on each clause. Its texts say what the subject needs, and leave out what the standard asks, since nobody on the work read it. The check script looks for that. Confirm the numbers and titles against public lists, because some are wrong: one of the four OSA read gave other titles to 27 of the numbers.
- Texts free to reuse with credit: APRA's CPS 234 and Australia's Essential Eight and Information Security Manual (all CC BY 4.0, the coat of arms and ASD's logo apart), and US federal law, rules and guidance (the NRC, the FDA (21 CFR Part 11 included), the SEC, TSA, FERC, the FBI's CJIS Security Policy and the Safe Drinking Water Act). OSA still writes its own titles, rationale and gaps.
- Texts whose publisher keeps the copyright or asks for consent, all handled as C5 is: ids and facts only, with OSA's own words for the rest. FINMA, the PRA and the Bank of England, the FCA, OSFI, the Basel Committee (non-commercial use with credit), SAMA, Qatar's NCSA, the IAEA, the IAASB's ISAE 3402, NERC, the NAIC, C4's CCSS, the Blockchain Security Standards Council, the ECB's TIBER-EU and cyber resilience oversight expectations, the CPMI-IOSCO guidance on cyber resilience, New York's 23 NYCRR Part 500 and the Bank of Mauritius's guideline on cyber and technology risk. The PCI standards sit behind a licence the reader accepts, so a founder downloads them, and no copy or extract goes into a repository.
- CSA's AI Controls Matrix: for personal, informational, non-commercial use, unmodified. The file keeps CSA's control ids, with OSA's own words, and takes nothing from CSA's own mappings.
- The Department of Energy's C2M2: Carnegie Mellon University holds the copyright, and the US Government lets others use, change and reproduce it. OSA still writes its own words.
- OWASP's standards and lists, MASVS among them: CC BY-SA 4.0, the licence of OSA's own data.
- FIPS 140-3: a US government work whose requirements stand in ISO/IEC 19790:2012, which ISO sells. The file maps its eleven areas from what NIST publishes, under ISO's clause numbers. Its texts say what an area needs, and leave out what the standard asks.
- API Standard 1164: sold by API, and OSA has not read it. The file's twelve topics and their numbers are OSA's own, so rate it from the text when a founder buys it.
- FINOS Common Cloud Controls: Community Specification License 1.0. The file keeps the control ids, with OSA's own words.
- BSI IT-Grundschutz Compendium: BSI reserves all rights. The file keeps the module numbers, with OSA's own English titles, rationale and gaps, and no German text. This differs from Grundschutz++ above.
- ANSSI's hygiene guide: the French open licence, Licence Ouverte v1. OSA still writes its own words.
- IEC 62443-3-3: IEC and ISA sell the text. OSA rated the published names of the requirements, so the file is marked as an estimate until a founder brings the standard. As for ISO 42001, its texts leave out what the standard asks.
- NHS England's toolkit, the CBB's Rulebook, SEBI's framework and the FCA Handbook: handled as C5 is, with the numbers and facts kept and everything else in OSA's own words.
- HITRUST CSF: its licence bars derivative works and partial use without written permission. Leave it alone until HITRUST agrees in writing.
- A publisher's mapping file that states no licence: use it for a cross-check only (step 3b).

### Before you rebuild an old mapping

In the 57 early mappings read against their texts in December 2026, about four rows in ten had a title from another clause, a number the text doesn't use, or no counterpart in it. So check the old file against the text first, and tell the founder what you find. Then build the new one from the text, never from the old file. Check three more things, each of which went wrong once in December 2026: the edition in force today, whether the PDF is the final text or a consultation draft, and whether the file's id and name describe the same standard (`pci_hsm` had held PCI PIN's requirements).

## 2. Look for a published crosswalk first

Search NIST's catalogue of registered crosswalks (OLIR) and the publisher's own site.

- The catalogue as JSON: `https://csrc.nist.gov/extensions/nudp/services/json/olir/informative-reference-catalog`. One entry, with its file's address and SHA-256: `.../informative-reference-catalog/details/{id}`. Send a User-Agent that names OSA, such as `osa-check/1.0 (+https://www.opensecurityarchitecture.org)`, and never one that poses as a browser. If the server refuses the request, ask a founder to download the file in a browser, or use another official copy. The files are `.xlsx`.
- Read the crosswalk's licence (step 1) before taking it as the base.
- Note the checksum of the file you used, and whether it matches the catalogue's.

## 3a. With a crosswalk: take it as the base

- Every pair in the crosswalk with a current base control goes into the mapping. Pairs with a withdrawn control stay out.
- Where the crosswalk pairs a clause with an enhancement such as AC-2(1), the pair counts for the base control (Russell, 1 November 2026). Report how many pairs come from enhancements only, and list them under `metadata.crosswalk_check.from_enhancements_only`, by control.
- Keep OSA's own pairs, and list them in `metadata.crosswalk_check.not_in_source`. Fill in `source`, `url`, `sha256`, `checked` (the date), `scope`, `source_has_none` (controls the crosswalk maps to no clause) and `added_from_source`. `data/framework-coverage/iso-27001-2022.json` is the model.

## 3b. Without one: three ratings

Three raters each rate every clause: three separate agents, given the same brief. You then build the mapping from their ratings.

The brief gives every rater:

- the same inputs: the official text with the list of clause ids, and the control statements from `data/nist/sp800-53-rev5.json`;
- a work folder of its own in the session's scratchpad. A rater works from its inputs alone, so it stays out of the other raters' folders, OSA's coverage files and patterns, the web and any publisher's mapping;
- what to list: current base controls, in the form `AC-02`, whose statements, put in place, directly meet part of what the clause asks. A control that supports the clause or shares its topic stays off the list;
- the house rules that settle common splits (`data/CLAUDE.md`, "Framework mappings"): a crosswalk pair on an enhancement counts for its base control; customer authentication maps to IA-08, with IA-02 added where multi-factor or separate-device authentication is asked for; a clause that asks for security policies in general takes PM-01 and every other family's -01 control, with PT-01 too where it covers personal data; and a clause on one topic takes the -01 control of that topic's family only, or of each family the topic draws on;
- the output, one JSON file: `{"rater", "method_notes", "clauses": [{"id", "controls": [{"id", "rationale"}], "coverage_pct", "gaps"}]}`, where `coverage_pct` estimates how much of the clause an organisation would meet by putting the listed controls in place;
- a check script to run before it hands back. Each rater may write its own, or you can give every rater the same tested script, as C5's raters had. It confirms that the clause ids match the list, in order, that each control is one of the 300 current base controls (those without `withdrawn` in the extract) and is named once, that each coverage figure is a whole number from 0 to 100, and that the copy check below passes.

Rate a large framework in groups of about 120 to 150 clauses, with three raters to a group. Grundschutz++ took five groups.

A publisher's spreadsheet may store clause numbers as numbers, so that CIS 3.10 reads as 3.1. Number each clause by its position within its parent, check that the ids are unique and complete, and put the same warning in the brief.

For an official text in another language, give every rater the same working English translation, made with fixed renderings of the modal verbs (must, should, may). Say in `metadata.disclaimer` that OSA read the text through its own working translation, which is not official.

Then build the mapping:

- Keep each pair that two or more raters name. A clause's coverage is the median of the three estimates. The raters see an enhancement's name and not its statement, so read the statements yourself for each clause left with no control. Where one rater named a control and an enhancement's statement asks for the same thing, add the pair and say so in `metadata.analysis`: Australia's ISM-1783, on signed route origin records, has SC-07 for SC-07(04).
- Then apply the house rule for policy clauses, whatever the raters named: each clause that asks for security policies in general gets the full set of -01 controls. The brief gives the raters this rule, so they may name the whole set themselves: two or more did for each of C5's three policy criteria, and the rule added nothing. Record the pairs the rule adds under `metadata.analysis.policy_rule`, clause by clause, with how many of them a rater had named. List the rule's clauses there even when it adds no pairs. Say in `method` that a control is listed where two raters named it or where the rule adds it. `bot-cyber.json` is the model.
- Once the controls are settled, write the titles and rationale from the raters' reasons. For the gaps, read the clause's own text beside the control statements and name what it plainly asks and no listed control gives, however many raters named it. Leave out a rater's gap that a listed control covers. A writer told to use only the gaps two raters named leaves the reviewer to add the rest, which was the commonest correction of the December 2026 rebuild. Writer agents with a checker script do this well. Give the writers and the reviewer NIST's statement for every enhancement the raters cite, from the `enhancements` of the control files. The raters' catalogue names enhancements only, and for RBI's Directions most of the reviewer's corrections were of claims that went further than an enhancement's statement. Then have a reviewer read every clause against the control statements: in CIS the review caught a claim that no control statement makes. Write what the listed controls leave out ("CM-07 leaves the list open"), and keep "SP 800-53 has no match" for a clause with no control: another control may cover the point. That was the commonest correction in the review of Australia's manual.
- Check with a script, as each rater does, that no run of seven or more words in a title, rationale or gap matches the source text. Hold titles further off under a licence with no derivatives: each CIS title shares at most three words in a row with CIS's own.
- The script can't see a translation or a close paraphrase, so tell the writers how to avoid one. A gap that follows a single sentence of the source is the usual fault. Build it from the control's side: name the control in which the organisation sets the point, say what to set, and join points from several requirements. Put a before-and-after pair in the brief. It helps and does not cure it: for BSI IT-Grundschutz the reviewers reworded such sentences in 13 of the first 18 modules, and in 44 of the 93 written with that pair in the brief. Two fresh readers who looked for this fault alone then found 14 more in the 111 reviewed modules. So give a reserved text both: the usual review for the facts, and a second reading for wording alone.
- Report the agreement of each two raters as a Jaccard index, the pairs both named divided by the pairs either named. So far it has run from 0.66 to 0.91, and higher for a text of only a few clauses.

Record it under `metadata.analysis`: `basis`, `checked`, `texts`, `method`, `pairs_named_by_three`, `pairs_named_by_two`, `pairs_named_by_one_and_left_out`, `pairs_per_rating`, `agreement_measure`, `agreement`, `coverage_agreement`, `pairs_note`, `not_mapped`, and for a law `commencement`, its dates of application by provision. `data/framework-coverage/cis-controls-v8.json` is the model, and `bot-cyber.json` for a law.

A publisher's own mapping may follow a different method, such as listing every related control. Compare it with OSA's privately, and let a founder decide before any file or page cites it. With a founder's yes, cite the comparison in `metadata.analysis.publisher_mapping`, in OSA's own words: the mapping's title, publisher, address and SHA-256, the date compared, the pairs in each and in both, and the main reasons the two differ. End `analysis.basis` with one sentence that gives the headline figure, since the framework page shows it. `data/framework-coverage/soc2-tsc.json` is the model.

## 4. Write the coverage file

Fields: `framework_id`, `framework_number`, `framework_name`, `metadata` (`source`, `version`, `disclaimer`, `jurisdictions`, `applicability_type`, `applicability_note`, `applicability_source` and the record from step 3), `weight_scale` (copy it from an existing file), `clauses` (each with `id`, `title`, `controls`, `coverage_pct`, `rationale` and `gaps`) and `summary` (`total_clauses`, `average_coverage` and the count in each coverage band).

Read the text's own scope clause for the label. `applicability_type` is the first of `mandatory`, `supervisory`, `market_driven` and `voluntary` that fits, as the schema defines them. The note says who has to meet the framework, or who chooses to, and by whose authority. The source is the page that settles it and the day you read it. Guidance from a regulator is `supervisory`, however firmly it is worded.

Write OSA's own short title for each clause unless step 1 allows quoting the publisher's. The rationale and gaps are always OSA's own words.

- A file that quotes English titles word for word names their source, with the credit its licence asks for, in `metadata.clause_titles_from`. The site prints it as "Clause titles are the source's own wording, from …". `clause_titles_licence` and `clause_titles_url` record the licence and the address. `data/framework-coverage/ncsc-caf.json` is the model.
- For a source in another language, `title` holds OSA's English title and a field named for the language holds the publisher's: `title_de` in BSI Grundschutz++, `title_th` in BOT's notification. Credit them in `metadata`: `clause_titles_{lang}_from` and `clause_titles_{lang}_url` for the source, `_licence` and `_licence_url` for the licence, or `_rights` and `_rights_url` for a text outside copyright, and `clause_titles_note` for what OSA did with the titles. Leave `clause_titles_from` out of such a file. The site shows German and Thai titles. For another language, add it to `LANGUAGES` in osa-website's `src/lib/titles-credit.ts` and to the clause tables of `src/pages/frameworks/[slug].astro` and `[slug]/coverage.astro`.

Keep the publisher's facts about each clause in fields of their own, such as CIS's `implementation_group`, and say what each holds in `metadata.clause_fields`. Where the clauses come in named parts with an order of their own, as CSF 2.0's GV, ID, PR and so on, give that order in `metadata.clause_groups`. Name the sections there too where the clauses' numbers run across them in no order, as Australia's manual has them.

Name the framework's parts in `metadata.clause_group_titles`, a heading for the start of each clause's number: `"A.5": "Organisational controls"` covers A.5.1 to A.5.37. The website lists the clauses under these headings and shows them as a side list. Where the numbers don't show the part, as in a law whose articles run on through its chapters, give each clause a `section` and use that as the key. Write the headings in OSA's own words in six words or fewer, unless step 1 allows quoting the publisher's, and say in `clause_titles_note` that OSA wrote them. Every clause needs a heading, and `validate_json.py` names any that has none. A framework of one short list, such as the OWASP Top 10, needs no headings.

## 5. Write the control side

Every control file gets the framework's id under `compliance_mappings`. Write it with a script in the session's scratchpad, never in `scripts/`, and run it from the osa-data root. It is safe to run twice, and it ends by checking that the two sides agree.

```python
import json
from collections import OrderedDict
from pathlib import Path

DATA = Path('data')
FRAMEWORK, SLUG = 'eu_ai_act', 'eu-ai-act'

coverage = json.load(open(DATA / 'framework-coverage' / f'{SLUG}.json'))
by_control = {}
for clause in coverage['clauses']:
    for cid in clause['controls']:
        by_control.setdefault(cid, []).append(clause['id'])

manifest = json.load(open(DATA / 'controls' / '_manifest.json'))
for entry in manifest['controls']:
    path = DATA / 'controls' / entry['file']
    control = json.load(open(path), object_pairs_hook=OrderedDict)
    control['compliance_mappings'][FRAMEWORK] = by_control.get(entry['id'], [])
    with open(path, 'w') as f:
        json.dump(control, f, indent=2, ensure_ascii=False)
        f.write('\n')

known = {e['id'] for e in manifest['controls']}
print('control ids in the coverage file but not in the catalogue:', sorted(set(by_control) - known))
coverage_pairs = {(cid, cl) for cid, cls in by_control.items() for cl in cls}
control_pairs = {(e['id'], cl) for e in manifest['controls']
                 for cl in json.load(open(DATA / 'controls' / e['file']))['compliance_mappings'][FRAMEWORK]}
print('pairs on one side only:', len(coverage_pairs ^ control_pairs))
```

Both printed lines should show nothing to fix: an empty list and 0.

The script adds a new framework's key at the end of `compliance_mappings`, and the diff then shows a comma added after the key before it. On a rebuild it does the same in any control file that lacks the key. Elsewhere the key keeps its place, so the files' framework order stays as it is. Each list follows the coverage file's clause order.

Other mapping branches touch the same control files. When one lands before yours, rebase onto it and run the script again, which writes your framework's key afresh in every control file.

## 6. Register on the website

Add the entry to osa-website's `content/frameworks.json`: `id`, `slug`, `name`, `fullName`, `summary`, `description`, `category`, `region`, `publisher`, `version` and `url`. The `summary` is the line on the framework's tile: say who or what the framework is for, in 30 to 80 characters with no full stop. The region must belong to one of the filter groups in `src/pages/frameworks/index.astro`. If it does not, the build stops and names the framework.

A new framework also raises the framework count in `README.md`, `CLAUDE.md`, `skills/osa-security-patterns/SKILL.md` and `skills/osa-control-mapping/SKILL.md`. Change them on the same branch.

## 7. Validate and check

```bash
python3 scripts/versions.py                   # the mapping's version, and the record of what changed
python3 scripts/validate_json.py              # ends with 0 errors
```

The validator also checks every framework's two sides: the coverage file and the control files must name the same pairs, and every control a coverage file names must be in the catalogue.

Build and serve the site from a worktree of osa-website, on a `feature/` branch from `origin/staging`:

- Point `src/data` at the root of your data worktree, since the site reads `src/data/data/...`, and link `node_modules` from `~/osa/website`: `ln -s <data worktree> src/data` and `ln -s ~/osa/website/node_modules node_modules`. Stage website files by explicit path: `.gitignore` names `node_modules/` as a folder, so git lists the link as a new file.
- Run `npm run build` in the worktree. Load the local database's tables before serving, `npx wrangler d1 execute osa-comments --local --file=schema.sql`, then serve with `npx wrangler pages dev dist --port 8788`.
- Read the framework page and its card at `/frameworks/{slug}.md`, and run `python3 tests/agent-surface/checks.py http://127.0.0.1:8788`.

The checks read what they expect from the data, so a data change can change how many run, and a check that assumes something about the data can fail, such as which frameworks keep pairs of OSA's own. Change such a check in a website pull request that merges with the data one, and say in both pull requests why the count moved.

Look at the page sizes in `dist/frameworks/{slug}/`. The Grundschutz++ coverage page, with 657 clauses, is 1.9 MB, so raise splitting with a founder for a framework of that size.

## 8. Report

Give the founder the clause count, the number of pairs, the average coverage, the clauses with no control, and how each figure was reached: from the crosswalk and OSA's additions, or from the ratings with their agreement. Compute every figure from the files. Name each judgement call too, such as adding a clause: BOT's section 9 became one because section 10.1 relies on its criteria.

## An existing mapping: check, rebuild or retire

Check a mapping against the edition in force before you change it. A rebuild then follows steps 2 to 8.

- Record the edition the file maps in `metadata.edition`: `used`, `url`, and `replaced` where it took over from an earlier one. Record the check in `metadata.edition_check`: `checked`, `basis`, `sources`, `changes` and `titles`, with the rows that changed in `clauses_edited`, `clauses_added` and `clauses_removed`. `data/framework-coverage/cis-controls-v8.json` is the model.
- While a rebuild is under way, give the framework's entry in osa-website's `content/frameworks.json` the `status` `updating`, a `statusNote` naming the document the mapping is moving to, and `replacedBy` linking it. Keep the id and slug, so links keep working, and remove the status when the rebuild lands.
- To retire a framework, keep its number in `data/framework-numbers.json` and give it `retired` (the date), `name`, `replaced_by` (a number in use) and `note`. The framework list shows it at the foot of the page. Then delete its coverage file and take its key out of each control file in place, so a file loses only those lines. Remove its registry entry, lower the counts (step 6), and send its pages and cards to its successor with 301s in osa-website's `public/_redirects`, as `eba_ict` went to DORA.
- When the registry gains a field or a status value, raise the API's version as osa-website's `CLAUDE.md` says.
- Some publishers keep changing a catalogue in place, as BSI does with Grundschutz++ in its repository. Compare the new version with the one the file follows, matching requirements by the publisher's own stable id (BSI's uuid), and read every field: ids, titles, statements, guidance, parameters and enhancements. Rate the added requirements and the ones whose wording or enhancements changed, by three raters as in step 3b. Keep the rest as rated, under their new ids where the publisher renumbered them. Record the renumbering in `edition_check` (`ids_changed`) and tell readers to match an older copy by the stable id, because a reused id names a different requirement. `data/framework-coverage/bsi-grundschutz-plus-plus.json` is the model, from the update of 9 December 2026: 11 of 657 requirements rated, 646 kept.
- For a small edit, such as new titles, change the lines themselves and check that the file still parses. A re-save with `json.dump` spreads arrays that some files keep on one line, such as `crosswalk_check.added_from_source`, over many lines, and the real change gets lost in the diff. Read `git diff --stat` before committing.
- When you retitle clauses, search every coverage file for the old titles, because other files copy them: BIO2 had ISO/IEC 27002's titles with "(BIO2)" added.
