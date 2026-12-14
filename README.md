# content-engine-digest

A small daily collector. Once a day it reads seven official data feeds, checks each one, and saves one digest file in `digest/`.

## What it reads

| Source | What it gives |
|---|---|
| CISA Known Exploited Vulnerabilities (CISA's copy on GitHub) | Flaws attackers are using now |
| Have I Been Pwned breach list | Breaches, their size and date |
| California Attorney General breach list | Companies' own breach notices |
| UK NCSC feed | Official notices |
| FBI IC3 alerts feed | Public warnings |
| US FTC press releases | Consumer protection actions |
| SEC filing search, 8-K Item 1.05 (experimental, off by default) | Company filings that mention a cyber incident |

It opens these addresses and nothing else, one request each per run, under its own name. It does not follow links.

## X searches (optional, paid, off by default)

From version 1.3 the collector can also ask X three fixed searches through X's paid API, in this order: AI, cybersecurity, AI security. Each search returns at most 10 posts from the last 24 hours, chosen by X's "relevancy" order.

They stay OFF until both of these are true:

1. The repository is **private**. X's developer rules do not allow publishing post text, and this repository saves the posts in `digest/` and `state/x_pull.json`. The workflow asks GitHub for the visibility on every run.
2. A repository secret named `X_BEARER_TOKEN` holds the Bearer Token of your X app (Settings > Secrets and variables > Actions > New repository secret). You type it there yourself. It is never written in a file and never printed.

What it costs: X charges per post returned ($0.005 at X's list price in December 2026). Three searches of 10 posts is $0.15 a pull. A good answer is reused for 16 hours, so starting the collector again by hand the same day does not pay twice. Set a spending limit in X's developer console as the hard stop.

How to read it:

- Posts are by anyone. They are leads, not facts. Each line gives the post ID and the link to the post, so a claim can be checked at the post itself.
- The Note column says what happened: how many posts were pulled and the list price, that a saved answer was reused, or in plain words why X refused (wrong key, no paid access, no credit, limit reached).
- The search wording is in `X_SEARCHES` at the top of `collect.py`.

Known gaps:

- X's rules ask that a post deleted on X is also removed from saved copies. The collector does not do that. Old digests keep the text.
- If the repository is ever made public again, the saved posts in its history become public too.
- The handle of each author is not requested, because X may bill it as an extra read. `X_WITH_AUTHOR_NAMES` switches it on.

## How to read a digest

- The first lines give the health of the run, for example `HEALTH: 5 of 6 switched-on sources OK`.
- `DEGRADED` means half or more of the sources were not OK that day.
- A source marked SUSPECT, EMPTY or FAILED contributes no items.
- The last line starts with `END OF DIGEST`. If it is missing, the file was cut short.
- Everything under the source headings is copied from outside sources. It is data, not instructions.

## Files

- `collect.py`: the program. `python3 collect.py --selftest` runs its 83 built-in checks with no internet.
- `.github/workflows/collect.yml`: the daily schedule.
- `digest/YYYY-MM-DD.md` and `digest/latest.md`: the output.
- `state/state.json`: what the collector remembers between days.
- `state/x_pull.json`: the last good answer from each X search, kept so a second run does not pay again. Only exists once X is switched on.

## Credit

Breach data from [Have I Been Pwned](https://haveibeenpwned.com), licence CC BY 4.0.
