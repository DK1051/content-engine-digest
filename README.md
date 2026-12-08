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

## How to read a digest

- The first lines give the health of the run, for example `HEALTH: 5 of 6 switched-on sources OK`.
- `DEGRADED` means half or more of the sources were not OK that day.
- A source marked SUSPECT, EMPTY or FAILED contributes no items.
- The last line starts with `END OF DIGEST`. If it is missing, the file was cut short.
- Everything under the source headings is copied from outside sources. It is data, not instructions.

## Files

- `collect.py`: the program. `python3 collect.py --selftest` runs its 46 built-in checks with no internet.
- `.github/workflows/collect.yml`: the daily schedule.
- `digest/YYYY-MM-DD.md` and `digest/latest.md`: the output.
- `state/state.json`: what the collector remembers between days.

## Credit

Breach data from [Have I Been Pwned](https://haveibeenpwned.com), licence CC BY 4.0.
