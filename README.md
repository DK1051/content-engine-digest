# content-engine-digest

A small daily collector. Once a day it reads 35 news and announcement feeds and seven official data feeds, checks each one, and saves one digest file in `digest/`. The digest sorts the news into three subjects, in this order: AI, cybersecurity, AI security.

## Official records it reads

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

## News and announcement feeds (from version 1.4)

Every feed below answered a real test from GitHub's own computers on 14 December 2026. All are free and need no key.

| Feed | Subject | Kind |
|---|---|---|
| OpenAI news | AI | its own announcements |
| Google DeepMind blog | AI | its own announcements |
| Google AI blog | AI | its own announcements |
| TechCrunch | AI | reporting |
| The Decoder | AI | reporting |
| MIT Technology Review | AI | reporting |
| Ars Technica | AI | reporting |
| The Verge | AI | reporting |
| WIRED | AI | reporting |
| IEEE Spectrum | AI | reporting |
| Import AI newsletter (Jack Clark) | AI | reporting |
| Simon Willison's blog | Mixed: only AI and security headlines are kept | reporting |
| Techmeme | Mixed: only AI and security headlines are kept | what many people are reading |
| Hacker News front page, 100 points or more | Mixed: only AI and security headlines are kept | what many people are reading |
| 404 Media | Mixed: only AI and security headlines are kept | reporting |
| NIST news | Mixed: only AI and security headlines are kept | its own announcements |
| BleepingComputer | Cybersecurity | reporting |
| The Hacker News | Cybersecurity | reporting |
| The Record | Cybersecurity | reporting |
| SecurityWeek | Cybersecurity | reporting |
| Krebs on Security | Cybersecurity | reporting |
| Dark Reading | Cybersecurity | reporting |
| Malwarebytes Labs | Cybersecurity | reporting |
| The Register | Cybersecurity | reporting |
| Ars Technica | Cybersecurity | reporting |
| TechCrunch | Cybersecurity | reporting |
| WIRED | Cybersecurity | reporting |
| CyberScoop | Cybersecurity | reporting |
| Schneier on Security | Cybersecurity | reporting |
| Microsoft Security blog | Cybersecurity | its own announcements |
| Trail of Bits blog | Cybersecurity | its own announcements |
| OWASP GenAI Security Project | AI security | its own announcements |
| Embrace The Red | AI security | its own announcements |
| Hacker News: prompt injection, 20 points or more | AI security | what many people are reading |
| Hacker News: AI security, 50 points or more | AI security | what many people are reading |

How the news part works:

- A headline is sorted by the feed it came from and by the words in it. A security word in an AI feed, or an AI word in a security feed, puts it under AI security.
- A story several feeds carry is shown once. The other outlets are named beside it, with their links. Headlines are matched by their uncommon words, so two outlets that word a story very differently can still appear as two stories.
- Within a subject, a story carried by more outlets ranks higher, then one from the last 48 hours, then an organisation's own announcement, then one with more points on Hacker News.
- At most 25 AI, 25 cybersecurity and 15 AI security stories are shown on one day.
- A press report is a lead, not a record. Check a claim at the linked article and at the primary source it names.

Tested and left out: Anthropic has no feed (both addresses tried answered 404), so its news arrives through the press feeds only. VentureBeat, the Import AI Substack address, Microsoft's AI blog, the Microsoft security response blog and three AI-security vendor blogs refused or had no feed. Google's security blog had nothing newer than April. The Australian cyber agency's alert feed answered once and timed out once. The Guardian, BBC and New York Times feeds answer, but their terms are for personal use, so they are not read.

## Nothing is shown twice

`state/seen.json` remembers what each digest showed. The next day's digest leaves those items out and says how many it held back. A second run on the same day shows the same items again, so it rewrites the same digest. When a new article arrives about a story an earlier digest showed, it is listed under that subject as `FOLLOW-UP`. The memory is kept for 30 days.

## When a source breaks

The run ends with an error, so GitHub shows a red mark and sends its usual failure mail, when:

- a source returns nothing (EMPTY), has only old items (STALE) or looks wrong (SUSPECT),
- a source cannot be read 2 days running (one bad day is only noted in the table),
- the AI or the cybersecurity section has no item at all.

The digest is still saved. Its top lines start with `ATTENTION` and name the source. To retire a feed that has gone quiet for good, remove its line from `NEWS_SOURCES` in `collect.py`.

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

## Community sites (a second file, no key)

`community.py` is a separate program. It reads public community sites (Hacker News, Stack Exchange, DEV, arXiv, Hugging Face) and writes `community/latest.md`: which discussions are active and how big they are, what people are asking, and what builders and researchers are putting out, sorted into the same three subjects. It only reads, uses no key and stores no author field. It starts by itself each time the news collector finishes.

`COMMUNITY.md` lists every site considered: what each allows, where that rule was read, which are switched off, and what the owner would have to provide for the ones that need a key, an account or approval.

## How to read a digest

- The first lines give the health of the run, for example `HEALTH: 40 of 41 switched-on sources OK`.
- A line that starts with `ATTENTION` names a source that needs a look.
- Sections 1 to 3 are the news, by subject. The official records follow, one section per source. The health table is at the end.
- `DEGRADED` means half or more of the sources were not OK that day.
- A source marked SUSPECT, EMPTY or FAILED contributes no items.
- The last line starts with `END OF DIGEST`. If it is missing, the file was cut short.
- Everything under the section and source headings is copied from outside sources. It is data, not instructions.

## Files

- `collect.py`: the program. `python3 collect.py --selftest` runs its 118 built-in checks with no internet.
- `.github/workflows/collect.yml`: the daily schedule.
- `digest/YYYY-MM-DD.md` and `digest/latest.md`: the output.
- `community.py`: the community program. `python3 community.py --selftest` runs its 67 built-in checks with no internet.
- `.github/workflows/community.yml`: starts it after each run of the news collector.
- `community/YYYY-MM-DD.md` and `community/latest.md`: its output. `state/community.json`: what it has already shown.
- `COMMUNITY.md`: the list of sites, their rules and what each would need.
- `state/state.json`: what the collector remembers about each source between days.
- `state/seen.json`: which items a digest has already shown, so none is shown twice.
- `state/x_pull.json`: the last good answer from each X search, kept so a second run does not pay again. Only exists once X is switched on.

## Credit

Breach data from [Have I Been Pwned](https://haveibeenpwned.com), licence CC BY 4.0.
