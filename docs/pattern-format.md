# The pattern format

`data/schema/pattern.schema.json` defines the format of a pattern file. `formatVersion` in the file says which version it follows. A file without it follows 1.0.

A new version adds fields and leaves the meaning of the others as it was, so a program written for 1.0 reads a 1.1 file. A change that breaks this would be version 2.0.

## 1.1 (December 2026)

Three optional additions join each pattern to the others in one graph. [pattern-graph.md](pattern-graph.md) gives the reasons, and the questions they answer.

| Field | Where | What it says |
|---|---|---|
| `formatVersion` | The pattern | The version this file follows |
| `type` | A component other than a person | What kind of part this is, from `data/part-types.json`. A sign-in service is `sign-in-service` in every pattern, whatever its name there. A type is one that two patterns or more share. A part that only its own pattern has is `own` |
| `stoppedBy` | A threat | The sets of controls that each stop the threat alone. Every control in a set is needed, and each set is another way to do it |

### How to write `stoppedBy`

Take each set by itself. With only its controls working, as the pattern describes them, and every other control missing, does the attack in the threat's description fail every time? If so, the set belongs in the list.

- Leave out a control the set can do without.
- Leave out a control that finds the attack, limits the damage, repairs it or sets a rule for people. It stays in `mitigatedBy`.
- Leave out a control whose work another one in the set already includes, as this pattern describes them. Where "strong encryption" is SC-28's, SC-13 adds the name of the algorithm.
- Count a gap the pattern itself admits, such as an old protocol or the days before a fix, as a failure of the set.
- When the description joins two attacks with "or", the set has to stop both. Two threats give a clearer answer.
- Write an empty list when the threat is a failure of people or process, such as a mishandled response to a breach. A plan and exercises make mistakes fewer and smaller, and only the real event shows how well they worked (Russell Wing, 25 December 2026).
- Write an empty list when no set stops the threat. The threat's `reason` says what remains. A threat with an empty list is never `mitigated`, which `check_patterns.py` checks.

So `[{"controls": ["AC-02", "IA-02"]}, {"controls": ["SC-07"]}]` reads: AC-02 and IA-02 together, or SC-07 alone. Each set is an object, so that a later version can add what the set relies on.

A relation between patterns took no new field. `content.preconditions` already names each pattern this one relies on.

Since January 2027 a threat may also name its entry in OSA's Threat Catalogue, with `catalogueId`. It's optional while the patterns are brought over, a few at a time. Where one threat of a pattern has it, they all do.

### How to choose a `catalogueId`

- Read the entry's name and definition, and ask what happens to the victim. Take the entry that says it most closely.
- One threat has one entry. A threat that fits two joins two events: split it, and give the new one the next number of the pattern.
- The steps that an attack goes through don't each need an entry. Take the one at the place where the threat strikes (`at`).
- The number names the family, as a control's does: `TH-PH-05` is in Physical attack.
- `catalogueRefs` keeps the ATT&CK ids of this very case. The entry's own links are wider.
- The entry has the main controls for the threat. `python3 scripts/pattern_tools.py threats SP-NNN` lists those the pattern lacks. Add one where the design uses it, and leave it where another part of the pattern does its work.
- When no entry fits, write to the team or open an issue. Don't bend the nearest one.

### How to write a threat

A good story says five things in two to four short sentences: who or what starts it, the weakness it needs, what happens (with the attack's common name, where it has one), what is lost, and what the pattern does about it. The order comes from AWS's grammar for threat statements ([Threat Composer](https://github.com/awslabs/threat-composer)).

"A visitor leaves a device shaped like a memory stick, and a colleague plugs it in. It tells the computer that it's a keyboard, and types commands within seconds (BadUSB). Here the computer refuses any device whose model isn't on your list."

## 1.0 (December 2026)

The pattern with its model: zones, components, steps, routes and the map in `architecture`, the controls with their emphasis, the threats with the controls that act against them, and a sentence for each related pattern.
