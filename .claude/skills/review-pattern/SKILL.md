---
name: review-pattern
description: Review an OSA security pattern as its second reader, checking the security, the model, the facts, the words and the pictures, and fixing what is wrong. Use after the new-pattern skill, before a pattern leaves draft, or when a founder asks for an audit or a quality review of one pattern or several.
metadata:
  internal: "true"
---

# Review a pattern

You are the second reader: someone who didn't write this pattern. Make sure a practitioner could follow it safely. CI already checks that its parts agree and that it has the right form (`scripts/check_patterns.py`), so spend your time on what a script can't judge. Read `.claude/skills/new-pattern/SKILL.md` for the rules the writer had.

Read the pattern before the writer's notes, so that you form a view of your own.

## In this order

1. **The security.** For each threat, would the controls named stop, detect or contain it? What would an attacker do that the pattern leaves out? Is any promise stronger than the design delivers? Read NIST's text in `data/controls/` for each critical control and for any you doubt.
2. **The model.** Follow each step as traffic. Does it go the way the text says? Is the control that proves who is calling true of that step? Would each `routes` entry hold in a real network? Is the accountable person the one who would be?
3. **The facts.** Every event the text reports says who and what, and links to its source among the references. Pick at least ten claims that would do most harm if wrong: laws, standards, dates, product features, key sizes, figures. Check each against its source today. Run `python3 scripts/pattern_tools.py links SP-NNN` and open what looks wrong.
4. **The words.** The bold lines are plain, short and exact. The technical lines are exact enough to act on. Each test can be tried, and can fail. Cut anything that is true of any system.
5. **The trade-offs.** Each is a decision two good architects could settle differently. The cost is real, the advice picks a side for a named setting, and none makes a critical control sound optional.
6. **The hand-overs.** The pattern doesn't overlap with its neighbours, and restates no number that another pattern owns.
7. **The pictures.** The map reads at a glance, with short straight lines and related parts together.

Fix what is wrong, and leave alone what is right. Run `python3 scripts/versions.py`, which writes the new version and its date when a reader would see the change, then run the checks in step 7 of the `new-pattern` skill.

## Report

Say what you changed and why, what you checked and found right, and what needs a person's judgement: a lawyer, an engineer in that field or a founder. List the figures that are OSA's own.

An agent's review doesn't take a pattern out of draft. Only a person's does, named in `metadata.reviewers`, and only a founder changes the status.

## Several patterns at once

Give each pattern to a reader of its own, and write one line for each finding: the pattern, the place, what is wrong, how sure you are and the fix. Bring the findings to the founder in order of the harm they could do. Look for what repeats: a fault in five patterns is a rule for `check_patterns.py`.
