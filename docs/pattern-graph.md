# One graph, many patterns

OSA's patterns are one graph. Each pattern is a view onto it for one topic: card payments, remote access, an AI agent. The parts, people, controls and threats in one view are often the same ones as in the next.

This note says where that idea leads, what works today, and what comes next. Russell Wing set the direction on 25 December 2026. `scripts/pattern_graph.py` builds the graph and asks it questions.

## The north star

Donald Knuth's work points the way.

- **One source, written for people and programs.** In [literate programming](https://www-cs-faculty.stanford.edu/~knuth/lp.html) one text gives both the document and the program. A pattern file works that way: the page, the drawings, the card for agents and the API all come from it.
- **Plain data that any algorithm can use.** [The Stanford GraphBase](https://www-cs-faculty.stanford.edu/~knuth/sgb.html) puts very different subjects into one simple form of graph, so that a new question needs a new program and no new data. The graph here is nodes and links in plain JSON.
- **Exact answers to covering problems.** Which controls act against every threat, and which few are enough, are questions of the kind [Volume 4](https://www-cs-faculty.stanford.edu/~knuth/taocp.html) of The Art of Computer Programming treats.
- **Optimise when there is a reason to.** The whole graph loads in under a second, so it needs no database.

### Towards proof

Formal methods are the long-term aim: show by proof that a design stops the threats it names. A pattern is a finite model, so a question about it can be settled completely. The first proofs are here already. `check_patterns.py` shows from the steps that every path to SP-026's card systems goes through the administration gateway. The sets of controls that stop a threat are a logical formula, which a solver can take as it stands.

A proof is about the model. The real system has facts the model takes as given: the firewall runs the rules it was given, the steps drawn are all the steps there are, nobody holds the door open for a stranger. So a result reads "this design stops these threats, if these facts hold". The facts become a list to check, and each step's `test` is the start of it. People belong in the model too: what each role can do is recorded, so the graph can say what still holds when one of them is deceived or turns against the organisation.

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
| What has to be in place before SP-026? | `ask needs SP-026` |
| What do two patterns need together? | `ask shared SP-026 SP-029` |
| Which attack techniques has no pattern covered? | `ask uncovered` |
| Which threats lose most if a control is missing? | `ask weakest SC-12` |

## What the format adds for it

Version 1.1 of the [pattern format](pattern-format.md) records three facts the graph lacked. Every pattern says what type its parts are. SP-026, SP-029 and SP-057 say which controls stop each threat, and the rest follow in batches. Until then the question answers "not yet" for them and says what is missing.

| Fact | Question it answers | Command |
|---|---|---|
| The type of each part, the same in every pattern | What stops, in every pattern, if the sign-in service fails? | `ask fails sign-in-service` |
| Which controls stop a threat together, and which can stand in for each other | Which threats are no longer stopped if one control is missing? | `ask without SP-026 SC-07` |
| The same | Which few controls stop every threat that can be stopped? | `ask enough SP-026` |
| The version of the format | Can my program read this file? | `formatVersion` in the file |

`fewest` and `enough` ask different things. The first takes one control that acts against each threat. The second takes whole sets, each of which stops one.

## What the trial showed

Two AI raters each read all 45 threats of the three patterns, without seeing the other's answers. They agreed on 41 of them. The patterns' own text settled the rest. Both raters are the same model, so the agreement shows that the rules are clear. Whether an answer is right still takes a person who knows the subject.

- 12 of the 45 threats have a set of controls that stops them. For the other 33, the controls stop some of it, find it or limit the damage.
- Each of the 12 has one set only. If one control in that set fails, the rest of the list finds the attack or limits the damage, and nothing else stops it.
- Four threats were marked `mitigated` and had nothing that stops them. They now say what remains, and a rule keeps it so. Russell judged the fourth, a mishandled response to a breach: a plan and exercises reduce the harm, and nothing stops it.
- A fourth field, for the reason one pattern names another, was tried and dropped. The preconditions already hold 208 such links, across every pattern.
- SP-026 asks for a second factor and shows no sign-in service, so `fails` can't tell what a sign-in outage does to it.

## What comes next

1. The other patterns get their sets in batches. Two raters read each threat separately, and a third settles the differences.
2. The next gap is already in sight: what depends on what. `fails` counts the steps at the part that failed, and at anything that runs on it. What later steps then lose is unknown, because the steps have an order and nothing says which one depends on which. In the same way, SP-056 says in its text that most services depend on the company sign-in, and its model has no link between them. Proof needs those links.
