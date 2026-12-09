# Open Security Architecture skills

Two skills that teach an AI agent to use OSA in a few requests instead of working the site out page by page. Claude Code installs both as one plugin. Any other tool that reads the Agent Skills format (`SKILL.md`) can use the same files.

## osa-security-patterns

How to find the pattern for a kind of system, get its critical controls with their framework clauses and the threats each one mitigates, and read a framework's clause list. In a test of twelve runs on three tasks in October 2026, agents given the skill answered in a median of 12 requests and about three and a half minutes. Agents left to work the site out took 23 requests and five and a half minutes. Every answer in both groups was correct.

## osa-control-mapping

How to map an organisation's own controls to NIST SP 800-53 and then line them up against any of the frameworks OSA maps, up to five a request, to see the matching clauses and the gaps. The agent quotes the control text behind every pair, maps in both directions separately, checks against a published crosswalk and challenges its strongest pairs, and then a person reviews the table. The agent sends OSA only the SP 800-53 ids, and the organisation's control text stays with it.

A guide for people is at https://www.opensecurityarchitecture.org/foundations/map-your-controls/.

## Install in Claude Code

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

## Use the skills in other tools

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

## What the skills send

The skills need no key and hold no code. Each is one Markdown file of instructions.

With `osa-security-patterns`, your agent makes requests to `www.opensecurityarchitecture.org` only. It sends search words and the ids of what it looks up: patterns, controls, frameworks and ATT&CK techniques.

With `osa-control-mapping`, your control text stays on your machine. Your agent sends OSA just the SP 800-53 ids and the frameworks you chose. Where your controls follow a standard, the skill also asks your agent to check its table against a crosswalk from the standard's publisher, which your agent may fetch from that publisher.

## Changing a skill

The site serves each file at `https://www.opensecurityarchitecture.org/skills/{name}/SKILL.md`, so there is one address to give an agent. A change here reaches the site on the next build.

Claude Code keeps the copy a person installed until the plugin's version changes. So raise `version` in `.claude-plugin/plugin.json` in this folder with every change to a skill. `python3 scripts/check_skills.py` fails until you do, and prints the digest to record beside it.

## Licence

CC BY-SA 4.0, like the rest of this repository: https://creativecommons.org/licenses/by-sa/4.0/. Credit "Open Security Architecture, opensecurityarchitecture.org" when you reuse the skills.
