#!/usr/bin/env python3
"""Source probe. One request per address, never retried, under the collector's own name.
Prints one JSON line per candidate and writes probe-results.json. Reads nothing else."""
import json, re, ssl, sys, time, urllib.request, urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

UA = "content-engine-collector/1.2 (reads this feed once a day; contact: not set)"
C = [
 # id, subject, kind, url
 ("openai", "ai", "rss", "https://openai.com/news/rss.xml"),
 ("deepmind", "ai", "rss", "https://deepmind.google/blog/rss.xml"),
 ("google_ai", "ai", "rss", "https://blog.google/technology/ai/rss/"),
 ("anthropic_a", "ai", "rss", "https://www.anthropic.com/rss.xml"),
 ("anthropic_b", "ai", "rss", "https://www.anthropic.com/news/rss.xml"),
 ("microsoft_ai", "ai", "rss", "https://blogs.microsoft.com/ai/feed/"),
 ("microsoft_src_ai", "ai", "rss", "https://news.microsoft.com/source/topics/ai/feed/"),
 ("huggingface", "ai", "rss", "https://huggingface.co/blog/feed.xml"),
 ("meta_news", "ai", "rss", "https://about.fb.com/news/feed/"),
 ("nvidia", "ai", "rss", "https://blogs.nvidia.com/feed/"),
 ("nist", "ai", "rss", "https://www.nist.gov/news-events/news/rss.xml"),
 ("techcrunch_ai", "ai", "rss", "https://techcrunch.com/category/artificial-intelligence/feed/"),
 ("the_decoder", "ai", "rss", "https://the-decoder.com/feed/"),
 ("mit_tr_ai", "ai", "rss", "https://www.technologyreview.com/topic/artificial-intelligence/feed"),
 ("mit_tr", "ai", "rss", "https://www.technologyreview.com/feed/"),
 ("ars_ai", "ai", "rss", "https://arstechnica.com/ai/feed/"),
 ("verge_ai", "ai", "rss", "https://www.theverge.com/rss/ai-artificial-intelligence/index.xml"),
 ("venturebeat_ai", "ai", "rss", "https://venturebeat.com/category/ai/feed/"),
 ("simonw", "ai", "rss", "https://simonwillison.net/atom/everything/"),
 ("importai", "ai", "rss", "https://importai.substack.com/feed"),
 ("techmeme", "mixed", "rss", "https://www.techmeme.com/feed.xml"),
 ("hn_front", "mixed", "hn", "https://hn.algolia.com/api/v1/search?tags=front_page&hitsPerPage=50"),
 ("404media", "mixed", "rss", "https://www.404media.co/rss/"),
 ("wired_ai", "ai", "rss", "https://www.wired.com/feed/tag/ai/latest/rss"),
 ("guardian_ai", "ai", "rss", "https://www.theguardian.com/technology/artificialintelligenceai/rss"),
 ("bbc_tech", "mixed", "rss", "https://feeds.bbci.co.uk/news/technology/rss.xml"),
 ("nyt_tech", "mixed", "rss", "https://rss.nytimes.com/services/xml/rss/nyt/Technology.xml"),
 ("bleeping", "cyber", "rss", "https://www.bleepingcomputer.com/feed/"),
 ("thehackernews", "cyber", "rss", "https://feeds.feedburner.com/TheHackersNews"),
 ("krebs", "cyber", "rss", "https://krebsonsecurity.com/feed/"),
 ("therecord", "cyber", "rss", "https://therecord.media/feed"),
 ("securityweek", "cyber", "rss", "https://www.securityweek.com/feed/"),
 ("darkreading", "cyber", "rss", "https://www.darkreading.com/rss.xml"),
 ("schneier", "cyber", "rss", "https://www.schneier.com/feed/atom/"),
 ("troyhunt", "cyber", "rss", "https://www.troyhunt.com/rss/"),
 ("malwarebytes", "cyber", "rss", "https://www.malwarebytes.com/blog/feed/index.xml"),
 ("techcrunch_sec", "cyber", "rss", "https://techcrunch.com/category/security/feed/"),
 ("ars_sec", "cyber", "rss", "https://arstechnica.com/security/feed/"),
 ("register_sec", "cyber", "rss", "https://www.theregister.com/security/headlines.atom"),
 ("wired_sec", "cyber", "rss", "https://www.wired.com/feed/category/security/latest/rss"),
 ("risky_a", "cyber", "rss", "https://risky.biz/feeds/risky-business-news/"),
 ("risky_b", "cyber", "rss", "https://news.risky.biz/rss/"),
 ("cyberscoop", "cyber", "rss", "https://cyberscoop.com/feed/"),
 ("helpnet", "cyber", "rss", "https://www.helpnetsecurity.com/feed/"),
 ("cisa_adv", "cyber", "rss", "https://www.cisa.gov/cybersecurity-advisories/all.xml"),
 ("cisa_news", "cyber", "rss", "https://www.cisa.gov/news.xml"),
 ("google_sec", "cyber", "rss", "https://security.googleblog.com/feeds/posts/default"),
 ("ms_sec", "cyber", "rss", "https://www.microsoft.com/en-us/security/blog/feed/"),
 ("msrc_blog", "cyber", "rss", "https://msrc.microsoft.com/blog/feed"),
 ("acsc_alerts", "cyber", "rss", "https://www.cyber.gov.au/rss/alerts"),
 ("unit42", "cyber", "rss", "https://unit42.paloaltonetworks.com/feed/"),
 ("simonw_pi", "aisec", "rss", "https://simonwillison.net/tags/prompt-injection.atom"),
 ("simonw_sec", "aisec", "rss", "https://simonwillison.net/tags/security.atom"),
 ("embracethered", "aisec", "rss", "https://embracethered.com/blog/index.xml"),
 ("owasp_genai", "aisec", "rss", "https://genai.owasp.org/feed/"),
 ("aiid", "aisec", "rss", "https://incidentdatabase.ai/rss.xml"),
 ("trailofbits", "aisec", "rss", "https://blog.trailofbits.com/index.xml"),
 ("hiddenlayer", "aisec", "rss", "https://hiddenlayer.com/feed/"),
 ("protectai", "aisec", "rss", "https://protectai.com/blog/rss.xml"),
 ("lakera", "aisec", "rss", "https://www.lakera.ai/blog/rss.xml"),
 ("hn_pi", "aisec", "hn", "https://hn.algolia.com/api/v1/search_by_date?query=%22prompt%20injection%22&tags=story&hitsPerPage=30"),
 ("hn_aisec", "aisec", "hn", "https://hn.algolia.com/api/v1/search_by_date?query=AI%20security&tags=story&hitsPerPage=30"),
 ("hn_pi_pts", "aisec", "hn", "https://hn.algolia.com/api/v1/search_by_date?query=%22prompt%20injection%22&tags=story&numericFilters=points%3E%3D20&hitsPerPage=30"),
 ("hn_aisec_pts", "aisec", "hn", "https://hn.algolia.com/api/v1/search_by_date?query=AI%20security&tags=story&numericFilters=points%3E%3D50&hitsPerPage=30"),
 ("google_ai_direct", "ai", "rss", "https://blog.google/innovation-and-ai/technology/ai/rss/"),
 ("yonhap_en", "mixed", "rss", "https://en.yna.co.kr/RSS/news.xml"),
 ("koreaherald", "mixed", "rss", "https://www.koreaherald.com/rss/newsAll"),
 ("koreatimes_tech", "mixed", "rss", "https://www.koreatimes.co.kr/www/rss/tech.xml"),
 ("microsoft_blog", "mixed", "rss", "https://blogs.microsoft.com/feed/"),
 ("meta_ai", "ai", "rss", "https://ai.meta.com/blog/rss/"),
 ("jackclark", "ai", "rss", "https://jack-clark.net/feed/"),
 ("oneusefulthing", "ai", "rss", "https://www.oneusefulthing.org/feed"),
 ("platformer", "mixed", "rss", "https://www.platformer.news/rss/"),
 ("ieee_ai", "ai", "rss", "https://spectrum.ieee.org/feeds/topic/artificial-intelligence.rss"),
]

def pd(t):
    if not t: return None
    t = t.strip()
    try:
        d = datetime.fromisoformat(t.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception: pass
    try:
        d = parsedate_to_datetime(t)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception: return None

def rss(text):
    root = ET.fromstring(text)
    A = "{http://www.w3.org/2005/Atom}"; DC = "{http://purl.org/dc/elements/1.1/}"
    out = []
    for it in root.iter("item"):
        out.append((pd(it.findtext("pubDate") or it.findtext(DC + "date")), (it.findtext("title") or "").strip(), len(it.findtext("description") or ""), (it.findtext("link") or "").strip(), (it.findtext("description") or "")[:600]))
    for it in root.iter(A + "entry"):
        links = it.findall(A + "link")
        href = next((ln.get("href", "") for ln in links if ln.get("rel") in (None, "alternate")), links[0].get("href", "") if links else "")
        out.append((pd(it.findtext(A + "published") or it.findtext(A + "updated")), (it.findtext(A + "title") or "").strip(), len(it.findtext(A + "summary") or it.findtext(A + "content") or ""), href, (it.findtext(A + "summary") or it.findtext(A + "content") or "")[:600]))
    return out

def hn(text):
    return [(datetime.fromtimestamp(h["created_at_i"], timezone.utc), f'{h.get("title","")} [{h.get("points")} pts]', 0, h.get("url") or "", f'points={h.get("points")} comments={h.get("num_comments")} id={h.get("objectID")}') for h in json.loads(text)["hits"]]

now = datetime.now(timezone.utc)
res = []
ALL = {}
for cid, subj, kind, url in C:
    r = {"id": cid, "subject": subj, "url": url}
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
        with urllib.request.urlopen(req, timeout=40, context=ssl.create_default_context()) as resp:
            body = resp.read(40_000_000)
            r["http"] = resp.status; r["final_url"] = resp.geturl() if resp.geturl() != url else ""
        text = body.decode("utf-8-sig", errors="replace")
        r["bytes"] = len(body)
        items = hn(text) if kind == "hn" else rss(text)
        dated = sorted([i for i in items if i[0]], key=lambda i: i[0], reverse=True)
        r["items"] = len(items); r["dated"] = len(dated)
        r["with_summary"] = sum(1 for i in items if i[2] > 0)
        if dated:
            r["newest"] = dated[0][0].astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M")
            r["oldest"] = dated[-1][0].astimezone(timezone.utc).strftime("%Y-%m-%d")
            r["last24h"] = sum(1 for i in dated if (now - i[0]).total_seconds() < 86400)
            r["last72h"] = sum(1 for i in dated if (now - i[0]).total_seconds() < 3 * 86400)
            r["last7d"] = sum(1 for i in dated if (now - i[0]).total_seconds() < 7 * 86400)
            r["sample"] = [i[1][:110] for i in dated[:3]]
        r["ok"] = bool(items)
        cutoff = 8 * 86400
        ALL[cid] = [{"d": i[0].astimezone(timezone.utc).isoformat() if i[0] else None, "t": i[1][:300], "l": i[3][:500], "s": i[4]}
                    for i in items if not i[0] or (now - i[0]).total_seconds() < cutoff][:120]
    except urllib.error.HTTPError as e:
        r["ok"] = False; r["error"] = f"HTTP {e.code}"
    except Exception as e:
        r["ok"] = False; r["error"] = f"{type(e).__name__}: {str(e)[:120]}"
    r["secs"] = round(time.time() - t0, 1)
    res.append(r)
    print(json.dumps(r, ensure_ascii=False), flush=True)
out = sys.argv[1] if len(sys.argv) > 1 else "probe-results.json"
json.dump({"ran_at": now.strftime("%Y-%m-%d %H:%M UTC"), "results": res}, open(out, "w"), indent=1, ensure_ascii=False)
json.dump(ALL, open(out.replace("probe-results", "probe-items"), "w"), ensure_ascii=False)
print("OK:", sum(1 for r in res if r["ok"]), "of", len(res))
