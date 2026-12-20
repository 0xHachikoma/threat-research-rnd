#!/usr/bin/env python3
"""
Automated 5-Station Threat Research R&D Pipeline (v2 — Hardened)
Fixes:
  1. Strict glossary purity (every term must literally appear in article_text)
  2. Detection-engineering & hunting-first Cross-Platform Bridge (no generic IMDS/plist filler)
  3. Dynamic 60-Second Look Back (reads the latest file in teardowns/ instead of guessing)
  4. Cleaner Tavily query + domain filtering (no noisy CVE aggregators)
  5. Verbatim artifacts (code/HTTP/logs) + crisp analytical synthesis (no bulk prose copy-paste)
"""

import json
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup
from google import genai
from google.genai import types
from tavily import TavilyClient

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
MODEL_NAME = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")
TAVILY_API_KEY = os.environ.get("TAVILY_API_KEY")

REPO_ROOT = Path(__file__).resolve().parent.parent
TEARDOWNS_DIR = REPO_ROOT / "teardowns"
DATA_DIR = REPO_ROOT / "data"
SEEN_URLS_FILE = DATA_DIR / "seen_urls.json"
README_FILE = REPO_ROOT / "README.md"

PRIMARY_RSS_FEEDS = [
    "https://thedfirreport.com/feed/",
    "https://portswigger.net/research/rss",
    "https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss",
    "https://labs.watchtowr.com/rss/",
    "https://blog.sekoia.io/feed/",
    "https://www.huntress.com/blog/rss.xml",
    "https://unit42.paloaltonetworks.com/feed/",
    "https://redcanary.com/blog/feed/",
]

NOISY_TAVILY_DOMAINS = (
    "kitploit.com",
    "exploit-db.com",
    "vuldb.com",
    "opencve.io",
    "cvedetails.com",
    "cxsecurity.com",
)

MAX_CANDIDATES_TO_VET = 10
MIN_CRITIC_SCORE = 8
MAX_HTML_CHARS = 35000
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; ThreatResearchRnDBot/1.0)"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def load_seen_urls() -> List[str]:
    if not SEEN_URLS_FILE.exists():
        return []
    try:
        data = json.loads(SEEN_URLS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_seen_urls(urls: List[str]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    unique_urls = list(dict.fromkeys(urls))
    SEEN_URLS_FILE.write_text(json.dumps(unique_urls, indent=2), encoding="utf-8")


def get_previous_teardown_context() -> str:
    """Read the most recent committed teardown in teardowns/ for accurate spaced recall."""
    if not TEARDOWNS_DIR.exists():
        return "None yet (this is the first teardown in the repo)."
    md_files = sorted(TEARDOWNS_DIR.glob("*.md"), reverse=True)
    if not md_files:
        return "None yet (this is the first teardown in the repo)."
    latest = md_files[0]
    try:
        first_lines = latest.read_text(encoding="utf-8").splitlines()[:15]
        title_line = next((l.lstrip("# ").strip() for l in first_lines if l.startswith("# ")), latest.stem)
        return f"{title_line} (file: teardowns/{latest.name})"
    except Exception:
        return f"teardowns/{latest.name}"


def slugify(text: str) -> str:
    text = text.lower().strip()
    text = re.sub(r"[^a-z0-9\s-]", "", text)
    text = re.sub(r"[\s-]+", "-", text)
    return text[:60].strip("-") or "teardown"


def extract_json(raw: str) -> dict:
    raw = raw.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", raw, flags=re.DOTALL)
        if match:
            return json.loads(match.group(0))
        raise


def call_gemini_with_retry(
    client: genai.Client,
    prompt: str,
    temperature: float = 0.2,
    retries: int = 3,
    delay: int = 12,
) -> str:
    for attempt in range(1, retries + 1):
        try:
            response = client.models.generate_content(
                model=MODEL_NAME,
                contents=prompt,
                config=types.GenerateContentConfig(temperature=temperature),
            )
            return response.text.strip()
        except Exception as exc:
            err = str(exc)
            if ("429" in err or "RESOURCE_EXHAUSTED" in err or "503" in err) and attempt < retries:
                wait = delay * attempt
                print(f"[WARN] Gemini rate/transient error (attempt {attempt}/{retries}). Sleeping {wait}s...")
                time.sleep(wait)
            else:
                raise
    raise RuntimeError("Exceeded Gemini retry attempts")


def fetch_rss_candidates(seen_urls: List[str]) -> List[Dict[str, str]]:
    candidates: List[Dict[str, str]] = []
    seen_set = set(seen_urls)

    for feed_url in PRIMARY_RSS_FEEDS:
        try:
            resp = requests.get(feed_url, headers=HEADERS, timeout=20)
            resp.raise_for_status()
            root = ET.fromstring(resp.content)
        except Exception as exc:
            print(f"[WARN] Failed to fetch feed {feed_url}: {exc}")
            continue

        items = root.findall(".//item") or root.findall(".//{[http://www.w3.org/2005/Atom](http://www.w3.org/2005/Atom)}entry")
        for item in items[:3]:
            title_el = item.find("title")
            if title_el is None:
                title_el = item.find("{[http://www.w3.org/2005/Atom](http://www.w3.org/2005/Atom)}title")
            title = (title_el.text or "").strip() if title_el is not None else "Untitled"

            link_el = item.find("link")
            link = ""
            if link_el is not None:
                link = (link_el.text or "").strip() or link_el.attrib.get("href", "").strip()
            else:
                atom_link = item.find("{[http://www.w3.org/2005/Atom](http://www.w3.org/2005/Atom)}link")
                if atom_link is not None:
                    link = atom_link.attrib.get("href", "").strip()

            if not link or link in seen_set:
                continue

            desc_el = item.find("description")
            if desc_el is None:
                desc_el = item.find("{[http://www.w3.org/2005/Atom](http://www.w3.org/2005/Atom)}summary")
            summary = ""
            if desc_el is not None and desc_el.text:
                summary = BeautifulSoup(desc_el.text, "html.parser").get_text(" ", strip=True)[:800]

            candidates.append(
                {
                    "title": title,
                    "url": link,
                    "source_domain": urlparse(link).netloc,
                    "summary": summary,
                }
            )
            if len(candidates) >= MAX_CANDIDATES_TO_VET:
                return candidates

    return candidates


def fetch_article_text(url: str) -> str:
    resp = requests.get(url, headers=HEADERS, timeout=25)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")
    for tag in soup(["script", "style", "noscript", "nav", "footer", "header", "aside"]):
        tag.decompose()
    article = soup.find("article") or soup.find("main") or soup.body or soup
    text = article.get_text("\n", strip=True)
    return re.sub(r"\n{3,}", "\n\n", text)[:MAX_HTML_CHARS]


def fetch_tavily_explainers(title: str, winner_url: str) -> str:
    """Use Tavily to fetch official docs / deep research explainers (filtering CVE spam)."""
    if not TAVILY_API_KEY:
        print("[WARN] TAVILY_API_KEY not set; skipping open-web explainer search.")
        return "[]"
    try:
        tavily = TavilyClient(api_key=TAVILY_API_KEY)
        query = f"{title} official documentation architecture explanation"
        res = tavily.search(query=query, max_results=6, search_depth="basic")
        results = res.get("results", [])
        slim = []
        for r in results:
            url = (r.get("url") or "").strip()
            if not url or url == winner_url:
                continue
            domain = urlparse(url).netloc.lower()
            if any(noisy in domain for noisy in NOISY_TAVILY_DOMAINS):
                continue
            slim.append(
                {
                    "title": r.get("title", ""),
                    "url": url,
                    "content": (r.get("content", "") or "")[:450],
                }
            )
        return json.dumps(slim[:4], indent=2)
    except Exception as exc:
        print(f"[WARN] Tavily search failed: {exc}")
        return "[]"


# ---------------------------------------------------------------------------
# LLM Stations
# ---------------------------------------------------------------------------
def station_2_vet_candidates(
    client: genai.Client, candidates: List[Dict[str, str]]
) -> Optional[Dict[str, str]]:
    prompt = f"""You are a senior threat researcher acting as a strict editorial gatekeeper.
Evaluate these candidate articles and pick ONLY ONE article that is genuine primary technical research.

AUTO-REJECT rules:
- Reject CVE news recaps, patch advisories, press releases, "threat landscape" summaries, or product marketing.
- Only approve if the article is likely to contain concrete technical artifacts (commands, payloads, HTTP/TLS headers, log snippets, Event IDs, code/script snippets, parser quirks, or a real discovery walkthrough).

Candidates JSON:
{json.dumps(candidates, indent=2)}

Respond with ONLY valid JSON:
{{
  "passed": true or false,
  "winner_url": "exact URL from list or empty string",
  "winner_title": "exact title or empty string",
  "reason": "1-2 sentences explaining why it passed or why all were rejected"
}}
"""
    raw = call_gemini_with_retry(client, prompt, temperature=0.1)
    decision = extract_json(raw)
    print(f"[Pass 1 Vetter] passed={decision.get('passed')} | reason={decision.get('reason')}")
    if not decision.get("passed") or not decision.get("winner_url"):
        return None
    for c in candidates:
        if c["url"] == decision["winner_url"]:
            return c
    return None


def station_3_write_draft(
    client: genai.Client,
    winner: Dict[str, str],
    article_text: str,
    prev_teardown_ctx: str,
    critic_feedback: Optional[str] = None,
) -> str:
    feedback_block = ""
    if critic_feedback:
        feedback_block = f"""
### REVISION REQUIRED — Address EVERY point from the Independent Critic below:
{critic_feedback}
"""

    prompt = f"""You are writing a deep, wire-level R&D teardown in clean GitHub-flavored Markdown.
Target reader: A cybersecurity threat researcher / detection engineer (4 YOE, personal macOS laptop, AWS/SaaS background) preparing for frontier security roles.

STRICT RULES:
- Anchor EVERY technical claim, command, payload, header, and log snippet strictly to the single provided primary article below. NEVER invent artifacts or mash up multiple reports.
- **NO GLOSSARY BLEED:** In the Foundational Glossary / 30-Second Prerequisite Check, define ONLY 3-5 high-signal technical terms that LITERALLY APPEAR in the Full Extracted Article Text below. NEVER carry over unrelated terms from memory or generic web-security lists.
- **TIGHT SYNTHESIS, VERBATIM ARTIFACTS:** Preserve HTTP requests, commands, headers, and code snippets verbatim in fenced blocks, but synthesize the surrounding narrative into crisp analytical breakdowns (do NOT paste huge paragraphs of article prose verbatim).
- **DETECTION-FIRST BRIDGE:** Section 3 must translate the article's exact primitives into concrete **telemetry, logs, and hunting queries**—NOT generic boilerplate like unrelated `launchd` plists or `IMDS` talk unless the article itself is about those.

{feedback_block}

Previous Teardown in Repo (for Section 5 spaced recall ONLY — do NOT bleed its terms into this teardown's glossary):
- {prev_teardown_ctx}

Primary Source Metadata:
- Title: {winner["title"]}
- URL: {winner["url"]}

Full Extracted Article Text:
{article_text}

Output EXACTLY this Markdown structure:

# Teardown: <Exact Primary Report Title>

* **Primary Source Anchor:** <Title> — <Author/Team if stated> (<Publish Date if stated>) — [Primary Report]({winner["url"]})
* **Zero-Assumptions Context:** (3-4 plain-English lines explaining what the normal tool/protocol/service is supposed to do, why orgs run it, and the baseline behavior before the attacker touches it)
* **Foundational Glossary (Strictly From This Article):** 3-5 concise definitions of key technical terms/acronyms that literally appear in this article and drive the exploit/technique.

---

## 1. How the Researcher Found It (The Messy Middle)
* **Seed clue:** The exact anomaly or question that kicked it off (strictly from the article; if omitted in the source, state plainly what the author disclosed).
* **Dead ends & gotchas:** What initially broke, stalled, or complicated the investigation.
* **Breakthrough pivot:** The exact observation or test that exposed the flaw/mechanism.

## 2. Line-by-Line Wire-Level Dissection (Strictly From This Report)
Walk through each technical step, payload, command, HTTP request, or log snippet directly from the report. Keep artifacts verbatim in fenced blocks; synthesize surrounding narrative crisply. Under each artifact, explain:
* **Under the hood:** Plain-English breakdown of every key token, flag, header, or API call.
* **Trust boundary broken:** The exact design assumption the attacker exploited.

## 3. Cross-Platform Detection & Hunting Bridge
* **AWS / Cloud / SaaS Telemetry:** Concrete log sources, fields, query parameters, or headers to hunt for this exact primitive (e.g., CloudTrail data events, ALB/CloudFront/Envoy/proxy logs, SaaS audit logs).
* **macOS / Local Endpoint Mapping:** How this same primitive surfaces locally on macOS (e.g., local reverse proxies, firewall/header handling, runtime boundaries, or Unified Logs) — stay directly tied to the article's core mechanic.

## 4. Safe Personal-Mac Lab (5-10 Min)
Provide a completely benign, local simulation runnable in Terminal or browser DevTools on a personal macOS laptop (NO live malware, NO untrusted URLs, NO real credential stores). Make sure it demonstrates the *core chaining mechanism* (e.g., if caching/state/header override matters, simulate that exact interaction in ~20 lines of local Python).
* **Run locally:** fenced command block.
* **What to look for:** Exact output proving the concept.
* **1-line cleanup:** exact command to remove any temp files or stop any local server.

## 5. Blind Recall Check
* **60-Second Look Back:** Prompt the reader to recall the core primitive from `{prev_teardown_ctx}` (if none exists yet, write "First teardown — no prior recall yet.").
* **Today's 2 Questions:** Two crisp, tough questions forcing `2 + 2 -> 4` reasoning (include collapsible `<details><summary>Reveal Answer</summary>...</details>` answers right underneath each).
"""
    return call_gemini_with_retry(client, prompt, temperature=0.2)


def station_4_independent_critic(
    client: genai.Client,
    winner: Dict[str, str],
    article_text: str,
    draft_md: str,
    tavily_results_json: str,
) -> Tuple[int, str, str]:
    prompt = f"""You are a skeptical staff security researcher reading this teardown draft for the VERY FIRST TIME.

Do TWO jobs:
1. **Strict Quality Audit (Score 1-10):**
   Check the draft against the primary article text:
   - **Glossary Purity (CRITICAL):** Verify every single term defined in the Foundational Glossary actually appears in the Primary Article Text. If ANY term is unrelated or leaked from another topic (e.g., CRLF/response splitting when it isn't in this article), **auto-score <= 6 and return REWRITE**.
   - **Source fidelity:** Are commands, payloads, and claims actually from the primary article (zero hallucinated mashups)?
   - **Detection-First Bridge:** Does Section 3 give real telemetry/hunting angles tied to the article (not generic filler)?
   - **Practical Lab:** Does the Safe Personal-Mac Lab genuinely simulate the core primitive (not just a trivial 1-step side effect) with a valid 1-line cleanup?
   - **Tight Synthesis:** Are large chunks of article prose pasted verbatim instead of synthesized cleanly?

2. **Supplemental External Explainers (From Tavily Search Results ONLY):**
   Pick 1-2 high-signal official docs or technical references from the verified Tavily JSON below (do NOT invent URLs outside that list). Skip low-signal CVE aggregators.

Primary Article URL: {winner["url"]}
Primary Article Text (excerpt):
{article_text[:20000]}

Tavily Open-Web Search Results JSON:
{tavily_results_json}

Draft Markdown to Critique:
{draft_md}

Respond with ONLY valid JSON:
{{
  "score": 1 to 10 integer,
  "verdict": "PASS" or "REWRITE",
  "critique": "Specific, actionable bullet points if anything is weak, leaked, generic, or missing.",
  "supplemental_explainers_md": "Markdown section titled '## 6. Supplemental External Explainers (Tavily Open-Web)' with 1-2 bullet points using verified URLs from the Tavily JSON above, or empty string if none are relevant."
}}
"""
    raw = call_gemini_with_retry(client, prompt, temperature=0.1)
    result = extract_json(raw)
    score = int(result.get("score", 0))
    critique = result.get("critique", "")
    explainers = result.get("supplemental_explainers_md", "").strip()
    print(f"[Pass 3 Critic] score={score}/10 | verdict={result.get('verdict')} | critique={critique}")
    return score, critique, explainers


def update_readme_index(rel_path: str, title: str, date_str: str, score: int) -> None:
    if not README_FILE.exists():
        return
    content = README_FILE.read_text(encoding="utf-8")
    entry = f"- **{date_str}** — [{title}]({rel_path}) *(Critic Score: {score}/10)*"
    if rel_path in content:
        return
    marker = "<!-- TEARDOWN_INDEX -->"
    if marker in content:
        updated = content.replace(marker, f"{marker}\n{entry}")
    else:
        updated = content.rstrip() + f"\n\n## Teardown Index\n{entry}\n"
    README_FILE.write_text(updated, encoding="utf-8")


# ---------------------------------------------------------------------------
# Main Pipeline
# ---------------------------------------------------------------------------
def main() -> int:
    if not GEMINI_API_KEY:
        print("[ERROR] GEMINI_API_KEY environment variable is missing.")
        return 1

    client = genai.Client(api_key=GEMINI_API_KEY)
    seen_urls = load_seen_urls()
    prev_ctx = get_previous_teardown_context()
    print(f"[Context] Previous teardown for spaced recall: {prev_ctx}")

    print("[Station 1] Fetching RSS candidates from primary research sources...")
    candidates = fetch_rss_candidates(seen_urls)
    if not candidates:
        print("[INFO] No new unseen candidates found. Exiting cleanly.")
        return 0

    print(f"[Station 2] Vetting {len(candidates)} candidate(s)...")
    winner = station_2_vet_candidates(client, candidates)
    if not winner:
        print("[INFO] No candidate passed the strict technical research gate. Exiting cleanly.")
        return 0

    print(f"[INFO] Winner selected: {winner['title']} ({winner['url']})")
    article_text = fetch_article_text(winner["url"])

    print("[Station 3] Writing initial 5-part teardown draft...")
    time.sleep(5)
    draft_md = station_3_write_draft(client, winner, article_text, prev_ctx)

    print("[Station 4] Running Tavily open-web search + Independent Reader & Critic...")
    tavily_json = fetch_tavily_explainers(winner["title"], winner["url"])
    time.sleep(5)
    score, critique, explainers_md = station_4_independent_critic(
        client, winner, article_text, draft_md, tavily_json
    )

    if score < MIN_CRITIC_SCORE:
        print(f"[INFO] Score {score}/10 below threshold ({MIN_CRITIC_SCORE}/10). Running 1 rewrite pass...")
        time.sleep(5)
        draft_md = station_3_write_draft(client, winner, article_text, prev_ctx, critic_feedback=critique)
        time.sleep(5)
        score, critique, explainers_md = station_4_independent_critic(
            client, winner, article_text, draft_md, tavily_json
        )

    if score < MIN_CRITIC_SCORE:
        print(f"[SKIP] Final draft scored {score}/10 after rewrite. Not committing low-quality output.")
        return 0

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    header_badge = f"> **Automated Critic Score:** `{score}/10` (Verified Single-Source + Tavily Open-Web)\n\n"
    final_md = header_badge + draft_md.rstrip()
    if explainers_md:
        final_md += "\n\n---\n\n" + explainers_md
    final_md += "\n"

    TEARDOWNS_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"{date_str}-{slugify(winner['title'])}.md"
    out_path = TEARDOWNS_DIR / filename
    out_path.write_text(final_md, encoding="utf-8")

    seen_urls.append(winner["url"])
    save_seen_urls(seen_urls)
    update_readme_index(f"teardowns/{filename}", winner["title"], date_str, score)

    print(f"[Station 5] Saved vetted teardown to {out_path} (Critic Score: {score}/10)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
