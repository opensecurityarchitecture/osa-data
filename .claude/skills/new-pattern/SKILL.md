---
name: new-pattern
description: Add a new OSA security pattern to osa-data, with its manifest entry, control names from NIST, threats, references that serve the documents they name, and the diagram that goes with it on the website. Use when a founder asks for a new pattern or a draft of one on a topic.
metadata:
  internal: "true"
---

# New pattern

A pattern is one JSON file in `data/patterns/`, an entry in `data/patterns/_manifest.json` and a diagram in osa-website's `public/images/`. The website builds the pattern's page, Markdown card and API answer from the file.

Work on a branch, and commit or push only when asked. Write the text a person reads in plain words, by the "Words on the page" rules in osa-website's `CLAUDE.md`.

## 1. Number and file name

Read `data/patterns/_manifest.json` and `data/patterns/_reserved.json`, and take the next number that neither has. A founder who has started a draft elsewhere holds its number in `_reserved.json`: add a line there to hold one, and remove it in the pull request that adds the pattern. SP-000 is the style reference and SP-999 the rendering test, so skip both. The file is `data/patterns/SP-NNN-descriptive-title.json`. The slug is the title in lowercase with hyphens, without the `sp-nnn-` prefix.

## 2. Read before writing

- `data/schema/pattern.schema.json` for the required fields.
- `data/patterns/SP-000-reference-pattern.json`, the reference for structure and diagrams.
- A recent full pattern for depth and tone, such as `SP-051-tokenised-asset-security-architecture.json` or `SP-052-decentralised-identity-verifiable-credentials.json`.
- `data/CLAUDE.md`, "Pattern Schema Key Fields" and "SVG Diagram Conventions".

## 3. Write the pattern

Top level: `$schema` (`"../schema/pattern.schema.json"`), `id`, `slug`, `title`, `summary` (one plain line for a list of patterns, 30 to 80 characters, no full stop), `description` (three to five sentences on what it protects, its control count and main families, and when it applies), `url` (`https://www.opensecurityarchitecture.org/patterns/sp-nnn`), `metadata`, `diagram` (`{"svg": "/images/drawn/sp-nnn-descriptive-title.svg"}`, where the website's build puts the drawing), `architecture` (the model, step 6) and `legend`.

`metadata`: `release` (YY.MM), `classification`, `status` `"draft"`, `type` `"pattern"`, `datePublished`, `dateModified`, `authors` by alias (Aurelius, Vinylwasp, Spinoza, Vitruvius), `reviewers` and `provenance`.

`content`: `description` (four to six paragraphs), `keyControlAreas` (seven to ten paragraphs, each naming its SP 800-53 controls inline), `assumptions`, `typicalChallenges`, `indications`, `contraIndications` and `threatResistance`.

`examples`: three to five categories of two to four examples each, and `Developing Areas` with five forward-looking paragraphs.

`controls`: 25 to 50 objects, each with `id`, `name`, `family`, `emphasis` (`critical`, `important` or `standard`), `functions` (`prevent`, `detect`, `respond`), `tier` (`basic` for what a small organisation starts with) and `effort`. At most half are `critical`. Use current base controls in the form `AC-02`. Check each against `data/controls/_manifest.json`, and pick its successor where the control is marked withdrawn. The sync in step 5 writes the names.

`controlFamilySummary`: each family code with its count.

`threats`: eight to twelve, each with `id` (`T-XXX-NNN`), `name`, `description` (three to five sentences), `mitigatedBy`, which names controls from this pattern's list, `status`, a `reason` saying what remains when the status is `partially-mitigated` or `residual`, and `catalogueRefs` with its ATT&CK techniques where they fit. The key is `name`, not `title`: the pattern card prints `name`, and SP-051 to SP-054 showed "undefined" until November 2026. Give every threat at least two controls, and every control at least one threat. A control that mitigates none of the pattern's threats belongs in another pattern, or a threat is missing.

`references`: eight to twelve, each with `title`, `url` and `note`. Open every address and confirm it serves the document the title names. In October 2026 a check of all patterns found 27 addresses that returned 404, used in 24 patterns.

`relatedPatterns`: a list of ids as strings (`["SP-029"]`), with `relatedPatternNames` in the same order. Each name is the related pattern's title, exactly as it stands.

`context`: `dataTypes`, `protocols`, `assetTypes`, `adversaryProfile`, `regulatoryScope` and `humanFactors`.

## 4. Manifest

Add `{ "id": "SP-NNN", "title": "...", "status": "draft", "controls": N, "file": "SP-NNN-descriptive-title.json" }` to `data/patterns/_manifest.json` in number order, and raise `total_patterns` by one. The manifest's `title` is the pattern's title, and `controls` is the length of its control list.

## 5. Names from NIST, then validate

```bash
python3 scripts/sync_nist.py        # writes each control's name as NIST has it
python3 scripts/validate_json.py    # ends with 0 errors
```

The validator's Pattern rules stage (`scripts/check_patterns.py`) checks that the parts of the pattern agree, and names the rule and the item where they do not. A new pattern meets every rule: `scripts/pattern_open_items.json` lists only the gaps that older patterns had when the check was added in December 2026.

The validator compares every control name in a pattern with NIST's, so let the sync write the names. Its Consistency stage checks that the manifest's title and count match the pattern, that a count the description states ("Maps 38 NIST 800-53 controls") matches the control list, and that each related pattern's name matches its title. When a control list changes later, change the description's count and the manifest's with it.

## 6. The model, which draws the diagram

Write the pattern's `architecture`: the zones and what you assume about each, the components in them, and the flows as numbered steps. `CLAUDE.md`, "Pattern Models", says how, and SP-056 is the example. Write the model before the prose. It shows which controls do the work, and where a step crosses from one zone to another without proving who is calling.

The website draws two pictures from the model when it is built: the map, which shows the whole pattern on one screen, and the steps in detail. For the map, run `node scripts/place-parts.mjs SP-NNN` in osa-website and put the rows it prints in the model's `map`. Where a component is made of others, give those `partOf`, and where one runs on another, give it `runsOn`. When the text says there is one way in or out, name it in `routes`, and the checks prove it. To see both, run `node scripts/draw-patterns.mjs` there and open the files in `public/images/drawn/`. When a drawing reads badly, shorten the step's words or take a step out.

## 7. Check it on the site

Build osa-website (`npm --prefix ~/osa/website run build`), serve it (`npx wrangler pages dev dist --port 8788` in `~/osa/website`) and read the pattern page, the card at `/patterns/sp-nnn.md` and `/api/v1/patterns/SP-NNN/crosswalk?emphasis=critical`. Then run `python3 tests/agent-surface/checks.py http://127.0.0.1:8788` in osa-website. From a data worktree, build in a website worktree set up as step 7 of the `add-framework-mapping` skill says.

The build also draws the pattern's preview image, the picture a shared link to its page shows. `scripts/og-images.mjs` runs after `astro build` and writes `dist/og/patterns/sp-nnn.png` from the pattern's map, or from the SVG that `diagram.svg` names when it has none, with the id and title in a band at the foot. It cuts a long title at a word. The image is made at each build and stays out of git. A `reserved` pattern, or one whose SVG is missing from `public/`, keeps the site's default image. The build fails, naming the pattern, when its page names an image the script could not draw, such as from an SVG that sharp cannot read. Open the PNG and check that the diagram reads at 1200 by 630.

## 8. Report

Give the founder the id and title, the controls by emphasis and family, the threats, the related patterns and anything left to decide. The pattern stays `draft` until a founder promotes it.
