# One graph, many patterns

OSA's patterns are one graph. Each pattern is a view onto it for one topic: card payments, remote access, an AI agent. The parts, people, controls and threats in one view are often the same ones as in the next.

This note says where that idea leads, what works today, and what comes next. Russell Wing set the direction on 25 December 2026. `scripts/pattern_graph.py` builds the graph and asks it questions.

## The north star

Donald Knuth's work points the way.

- **One source, written for people and programs.** In [literate programming](https://www-cs-faculty.stanford.edu/~knuth/lp.html) one text gives both the document and the program. A pattern file works that way: the page, the drawings, the card for agents and the API all come from it.
- **Plain data that any algorithm can use.** [The Stanford GraphBase](https://www-cs-faculty.stanford.edu/~knuth/sgb.html) puts very different subjects into one simple form of graph, so that a new question needs a new program and no new data. The graph here is nodes and links in plain JSON.
- **Exact answers to covering problems.** Which controls act against every threat, and which few are enough, are questions of the kind [Volume 4](https://www-cs-faculty.stanford.edu/~knuth/taocp.html) of The Art of Computer Programming treats.
- **Optimise when there is a reason to.** The whole graph loads in under a second, so it needs no database.

## Principles

1. The pattern files are the source. The graph is built from them each time, and nobody edits it.
2. The same thing has the same identity in every pattern. Its name on the page can differ.
3. A link says what it means, in a word from a fixed list.
4. A new field earns its place by a question the graph can't answer without it. The question goes into the tests first.
5. Fields are added, and a field in use keeps its meaning, so today's readers go on working.
6. A proof is only as good as the model it is about. Say what was checked, and against which facts.

## What it answers today

`python3 scripts/pattern_graph.py ask` lists the questions. For example:

| Question | Command |
|---|---|
| Which clauses of NIS2 bear on stolen accounts? | `ask reach T1078 nis2` |
| What is the Key Custodian accountable for, everywhere? | `ask duties key-custodian` |
| Which few controls act against every threat in SP-026? | `ask fewest SP-026` |
| What do SP-026's people reach only through the gateway? | `ask only_through SP-026 gateway` |
| What do two patterns need together? | `ask shared SP-026 SP-029` |
| Which attack techniques has no pattern covered? | `ask uncovered` |
| Which threats lose most if a control is missing? | `ask weakest SC-12` |

## What it can't answer yet

Four facts are missing from the format. Three have a question that waits for them, and the tests expect that question to fail until its fact is recorded.

| Missing | Question that waits | Proposal |
|---|---|---|
| Which parts are the same kind of thing. The sign-in service has a different name in several patterns | `fails`: what stops everywhere if sign-in fails? | A part names its type, from one list in the data. The list also says which pattern covers that type in depth, which joins one view to the next |
| Whether a threat's controls work together or stand in for each other | `without`: which threats are no longer stopped if one control is missing? | A threat lists the sets of controls that stop it, each set enough by itself. Its other controls detect it or limit the damage |
| Why one pattern names another | `needs`: which patterns come first? | A related pattern has a type beside its sentence: this pattern needs it, or it goes deeper, or it is another way to do the same job |
| Which version of the format a file follows | None. A program that reads the files needs it | A version number in the schema and the list of patterns, with a note of what each version added |

These are proposals. The next step tries them on three patterns, so that the founders can judge the result before the other patterns follow.
