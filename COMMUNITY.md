# Community collector: which sites it reads, which it does not, and why

`community.py` reads public community sites once a day and writes `community/latest.md`.
It only reads. It never posts, replies, follows, votes or messages. It uses no key, no account and no payment.

The rules below were read on 14 December 2026. Sites change their rules, so the date matters.
Today's item counts for each source are in the source table at the end of `community/latest.md`.

## What the file is for

The news digest lists stories. This file answers four other questions:

1. Which discussions are active right now, on which site, and how big are they (points, comments, votes)?
2. What are people asking? A question many people ask is a post waiting to be written.
3. What are builders and researchers putting out (projects, papers)?
4. Where is each subject being talked about? The table "Where the talk is today" counts items per site and subject.

What it does not do, on purpose: it does not track people. No author field is stored, and there is no list of
accounts to follow or reply to. Keeping records on individual people is a decision for the owner, not a default.

## Sites it reads (no key needed)

| Site | What is read | What the site allows | Where that was read |
|---|---|---|---|
| Hacker News | Threads with 40 points or more in the last 48 hours; Ask HN and Show HN posts of the last 7 days | A public search interface, 10,000 requests an hour per address, no key | hn.algolia.com/api and github.com/HackerNews/API (read as search excerpts, the pages themselves would not open for the reader) |
| Stack Exchange (Information Security, Artificial Intelligence, GenAI) | The most voted questions asked in the last 14 to 30 days | A public interface, 300 requests a day per address without a key. Content is licensed CC BY-SA, so each line links to its question | api.stackexchange.com/docs/throttle (search excerpt) and a staff answer on stackapps.com |
| DEV (dev.to) | The most liked articles of the last 7 days under the tags security, cybersecurity and ai | Published articles are readable through its interface without a key | developers.forem.com/api/v1 |
| arXiv | The 40 newest security papers that are also filed under AI or machine learning | A public interface, one request every three seconds. Titles are free to store and share (CC0) | info.arxiv.org/help/api/tou.html |
| Hugging Face | The papers on its newest daily lists, with users' votes | 500 requests per five minutes per address without a key | huggingface.co/docs/hub/rate-limits |

The collector makes 11 requests a run, one per source, with a three second pause between two requests to the same site.

## Tested on 30 December 2026, readable with no key, not built yet

| Site | What the test showed | What is missing |
|---|---|---|
| Bluesky, ready-made feeds | Its public interface listed feeds for "infosec" and "cybersecurity" and returned 30 posts for a feed, with likes, reposts, replies and time, with no login | A choice of feeds. In the test the 30 newest posts of the two feeds had at most 2 likes each, so traction there was low |
| GeekNews (news.hada.io, Korean) | Its feed returned 20 entries. Its robots.txt allows the front page and the feed to programs | The feed has no points, so ranking needs the front page. Kept for the later Korean account |

## Built and tested, but switched off

| Site | Why |
|---|---|
| Lobsters | Its robots.txt (the file where a site says what programs may read) allows only named search engines and closes every page to all other programs. Read live on 14 December 2026. The collector checked that file before reading, refused to read the site and raised an alarm, which is the behaviour wanted. It stays off unless Lobsters changes the file or gives written permission. |

## Sites that need something from the owner before anything can be built

Nothing below is built. No code in this repository uses a key for them.
Any key is typed by the owner into Settings > Secrets and variables > Actions. It is never written in a file, a chat or a log.

| Site | What the site requires | What the owner would have to provide | Cost as read |
|---|---|---|---|
| X | Its paid interface only | Paid credit on the X developer account. The search is already built in `collect.py` and is off | Pay per use |
| Reddit | "You must request access and get explicit approval before accessing any Reddit data through our API." Reading pages without the interface is covered by the same policy. A report of 26 December 2026, citing Reddit's own change notes, says Reddit stopped taking new requests for public access on 31 October 2026 | Nothing the owner can set up today, as reported. Only a contract with Reddit | Not published |
| Bluesky, searching posts by keyword | Refused without a login. Tested on 30 December 2026: the answer was 403 | A Bluesky account and an "app password" (a separate, limited password made in its settings) | Free |
| YouTube | A key for its data interface | A Google account, a Google Cloud project and an API key, and acceptance of Google's API terms | Free up to 10,000 units a day |
| Threads | Keyword search only for approved apps | A Meta developer app and Meta's approval after review. Without approval an app can search only its own posts | Free as read |

Where each rule was read: Reddit's Responsible Builder Policy on support.reddithelp.com; Bluesky's rate limit page and
a statement by one of its developers in the bsky-docs repository; developers.google.com/youtube/v3/getting-started;
developers.facebook.com/documentation/threads/keyword-search.

## Sites that do not allow it

| Site | The rule | Where read |
|---|---|---|
| Discord | "Do not mine or scrape any data, content, or information available on or through Discord services." | Discord Developer Policy, rule 20 |
| mastodon.social | Its terms forbid automated systems and data gathering tools | A TechCrunch report of 17 June 2025, not the terms themselves |
| LinkedIn | Automated activity and scraping software are prohibited | Only the titles of LinkedIn's help pages. The pages themselves refused the reader, so this row is not confirmed first-hand |

## Left out by choice, and not confirmed

| Site | Status |
|---|---|
| GitHub repository search | Allowed and works without a key (10 searches a minute). Left out: on 14 December 2026 the top results for new AI security and cybersecurity repositories held bait repositories with machine-made names. Adding it needs a filter and is the owner's decision. |
| infosec.exchange (a Mastodon server for security people) | Its rules on automated reading could not be found. Not built until they are read. |
| Telegram, TikTok, Facebook, Instagram, Lemmy, Product Hunt, Medium, Korean communities | Not checked. |

## Limits

- Sorting into AI, cybersecurity and AI security is done by words in the title, with the same rules as the news digest. A title can be misfiled.
- Sizes are not comparable between sites. A Hacker News point is not a DEV reaction. Each list therefore keeps the top two items of every site before filling the rest by size.
- English only.
- A thread is a lead, not a fact. Check a claim at the thread and at its primary source before using it.
- The request limits above are per address. GitHub's computers share addresses with other users, so a limit can be used up by someone else. The run then fails loudly for that source.
- A link can hold a writer's handle as part of the address (DEV does this). No separate author field is stored.
