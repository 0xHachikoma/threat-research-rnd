#!/usr/bin/env python3
"""
Automated 5-Station Threat Research R&D Pipeline (Full-Depth Edition)
- Preserves the FULL original report (no 35k/18k truncation, no thin summaries)
- Adds inline Basic Primers for foundational concepts (e.g., CRLF, headers, primitives)
- Runs per-concept Tavily searches and requires inline source URLs + References section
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

MAX_CANDIDATES_TO_VET = 10
MIN_CRITIC_SCORE = 8
MAX_HTML_CHARS = 150000
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; ThreatResearchRnDBot/1.0)"}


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
    SEEN_URLS_FILE.write_text(json.dumps(list(dict.fromkeys(urls)), indent=2), encoding="utf-8")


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
    max_output_tokens: int = 16384,
) -> str:
    for attempt in range(1, retries + 1):
        try:
            response = client.models.generate_content(
                model=MODEL_NAME,
                contents=prompt,
                config=types.GenerateContentConfig(
                    temperature=temperature,
                    max_output_tokens=max_output_tokens,
                ),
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


def extract_hard_concepts(client: genai.Client, title: str, article_text: str) -> List[str]:
    """Identify 2-4 foundational technical concepts in the report that need web-backed explainers."""
    prompt = f"""From this technical security article, list 2 to 4 foundational or non-obvious technical concepts/primitives that a reader MUST understand completely (e.g., 'carriage return CRLF HTTP header injection', 'hop-by-hop headers', etc.).

Title: {title}
Article excerpt:
{article_text[:12000]}

Respond with ONLY a JSON list of 2-4 concise search query strings:
["query 1", "query 2", "query 3"]
"""
    raw = call_gemini_with_retry(client, prompt, temperature=0.1, max_output_tokens=512)
    try:
        items = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip()))
        return [str(i) for i in items[:4]] if isinstance(items, list) else []
    except Exception:
        return [f"{title} technical explanation"]


def fetch_tavily_per_concept(queries: List[str]) -> List[Dict[str, str]]:
    """Run dedicated Tavily searches per concept so every supplemental claim has a verified URL."""
    if not TAVILY_API_KEY:
        print("[WARN] TAVILY_API_KEY not set; skipping open-web concept searches.")
        return []
    tavily = TavilyClient(api_key=TAVILY_API_KEY)
    collected: List[Dict[str, str]] = []
    seen = set()
    for q in queries:
        try:
            res = tavily.search(query=q, max_results=2, search_depth="basic")
            for r in res.get("results", []):
                url = r.get("url", "")
                if not url or url in seen:
                    continue
                seen.add(url)
                collected.append(
                    {
                        "concept_query": q,
                        "title": r.get("title", ""),
                        "url": url,
                        "content": (r.get("content", "") or "")[:600],
                    }
                )
        except Exception as exc:
            print(f"[WARN] Tavily search failed for '{q}': {exc}")
    return collected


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
    raw = call_gemini_with_retry(client, prompt, temperature=0.1, max_output_tokens=1024)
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
    tavily_sources: List[Dict[str, str]],
    critic_feedback: Optional[str] = None,
) -> str:
    feedback_block = ""
    if critic_feedback:
        feedback_block = f"""
### REVISION REQUIRED — Address EVERY point from the Independent Critic below:
{critic_feedback}
"""

    prompt = f"""You are producing a FULL-DEPTH, ZERO-COMPRESSION R&D teardown in GitHub-flavored Markdown.
Target reader: A cybersecurity threat researcher (4 YOE, macOS personal laptop, AWS/SaaS background) preparing for frontier security roles (Mandiant, CrowdStrike, Anthropic).

NON-NEGOTIABLE RULES:
1. **DO NOT SUMMARIZE OR DROP CONTENT.** Preserve EVERY section, attack technique, edge case, payload, HTTP request/response, header, command, and finding from the original article. If the original report covers 6 techniques, you MUST cover all 6 completely.
2. **Inline Basic Primers (Zero Assumed Basics):** Whenever a foundational concept appears (e.g., carriage return `\\r` / `0x0d` vs line feed `\\n` / `0x0a`, HTTP response framing, hop-by-hop headers, parser differentials, etc.), insert a short blockquote right there:
   `> **Basic Primer — <Concept>:** <plain-English byte-level explanation>`
3. **Inline Source Citations:** Whenever you draw on an external/supplemental explanation from the Tavily sources JSON below, cite it INLINE with a markdown link `[Source Title](exact_url)` — NEVER invent URLs not present in the primary article or Tavily JSON.

{feedback_block}

Primary Source:
- Title: {winner["title"]}
- URL: {winner["url"]}

Verified Supplemental Sources (Tavily):
{json.dumps(tavily_sources, indent=2)}

FULL Extracted Primary Article Text:
{article_text}

Output EXACTLY this Markdown structure:

# Teardown: <Exact Primary Report Title>

* **Primary Source Anchor:** <Title> — <Author/Team if stated> (<Publish Date if stated>) — [Primary Report]({winner["url"]})
* **Zero-Assumptions Context:** Plain-English setup explaining the normal protocol/tool, why organizations run it, and the baseline behavior before any attack.
* **Prerequisite Checklist:** Every foundational concept needed to read this report (with a 2-sentence definition for each).

---

## 1. How the Researcher Found It (The Messy Middle)
* **Seed clue:** Exact anomaly/question from the article.
* **Dead ends & gotchas:** What broke, stalled, or surprised the author.
* **Breakthrough pivot:** What exposed the real flaw.

## 2. Full Report Dissection (Nothing Omitted — Wire-Level Breakdown)
Walk through **EVERY** section, technique, payload, command, HTTP request/response, and artifact from the original report in order. Do NOT compress or skip techniques.
For each one include:
* Verbatim fenced code/HTTP block (`http`, `bash`, `python`, `html`, etc.)
* Inline `> **Basic Primer — ...:**` whenever a foundational primitive appears
* **Under the hood:** Byte/header/flag-level breakdown
* **Trust boundary broken:** Exact assumption violated

## 3. Cross-Platform Bridge
* **macOS Mapping:** Map the underlying primitive to macOS internals.
* **AWS / Cloud / SaaS Mapping:** Map the underlying primitive to cloud/API/identity architectures.

## 4. Safe Personal-Mac Lab (5–10 Min)
Benign local Terminal or DevTools simulation runnable on macOS (NO live malware, NO untrusted URLs, NO real credentials).
* **Run locally:** fenced command block
* **What to look for:** exact expected output
* **1-line cleanup:** exact cleanup command

## 5. Blind Recall Check
* **60-Second Look Back:** Recall 2 questions from the previous teardown.
* **Today's 2 Questions:** Two crisp `2 + 2 -> 4` questions with collapsible `<details><summary>Reveal Answer</summary>...</details>` answers.

## 6. References & External Explainers
List the primary report AND every verified external/Tavily URL cited inline above, with 1 line explaining why each reference is useful.
"""
    return call_gemini_with_retry(client, prompt, temperature=0.2, max_output_tokens=16384)


def station_4_independent_critic(
    client: genai.Client,
    winner: Dict[str, str],
    article_text: str,
    draft_md: str,
    tavily_sources: List[Dict[str, str]],
) -> Tuple[int, str]:
    prompt = f"""You are a skeptical staff security researcher reading this teardown draft for the VERY FIRST TIME.

Audit strictly (Score 1-10):
1. **Completeness (NO thin summaries):** Did the draft preserve ALL major sections, payloads, headers, and techniques from the full primary article, or did it skip/compress them? Auto-score < 8 if it feels like a short summary.
2. **Basics explained inline:** Are foundational primitives (e.g., carriage return / CRLF, framing, headers, flags) clearly explained with `> **Basic Primer:**` callouts?
3. **Inline source attribution:** Are supplemental claims backed by inline links from the Tavily JSON and listed in `## 6. References & External Explainers`?
4. **Safe Personal-Mac Lab:** Is the lab runnable on macOS, benign, and paired with a 1-line cleanup command?

Primary Article URL: {winner["url"]}
Full Primary Article Text:
{article_text}

Tavily Sources JSON:
{json.dumps(tavily_sources, indent=2)}

Draft Markdown to Critique:
{draft_md}

Respond with ONLY valid JSON:
{{
  "score": 1 to 10 integer,
  "verdict": "PASS" or "REWRITE",
  "critique": "Specific missing techniques, skipped basics, missing inline citations, or lab fixes required."
}}
"""
    raw = call_gemini_with_retry(client, prompt, temperature=0.1, max_output_tokens=2048)
    result = extract_json(raw)
    score = int(result.get("score", 0))
    critique = result.get("critique", "")
    print(f"[Pass 3 Critic] score={score}/10 | verdict={result.get('verdict')} | critique={critique}")
    return score, critique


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


def main() -> int:
    if not GEMINI_API_KEY:
        print("[ERROR] GEMINI_API_KEY environment variable is missing.")
        return 1

    client = genai.Client(api_key=GEMINI_API_KEY)
    seen_urls = load_seen_urls()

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
    print(f"[INFO] Extracted {len(article_text)} chars from primary report.")

    print("[Station 2.5] Extracting dense concepts & running per-concept Tavily searches...")
    queries = extract_hard_concepts(client, winner["title"], article_text)
    print(f"[INFO] Concept queries: {queries}")
    tavily_sources = fetch_tavily_per_concept(queries)
    print(f"[INFO] Collected {len(tavily_sources)} verified Tavily reference(s).")

    print("[Station 3] Writing FULL-DEPTH 5-part teardown draft...")
    time.sleep(5)
    draft_md = station_3_write_draft(client, winner, article_text, tavily_sources)

    print("[Station 4] Running Independent Reader & Critic...")
    time.sleep(5)
    score, critique = station_4_independent_critic(
        client, winner, article_text, draft_md, tavily_sources
    )

    if score < MIN_CRITIC_SCORE:
        print(f"[INFO] Score {score}/10 below threshold ({MIN_CRITIC_SCORE}/10). Running 1 rewrite pass...")
        time.sleep(5)
        draft_md = station_3_write_draft(
            client, winner, article_text, tavily_sources, critic_feedback=critique
        )
        time.sleep(5)
        score, critique = station_4_independent_critic(
            client, winner, article_text, draft_md, tavily_sources
        )

    if score < MIN_CRITIC_SCORE:
        print(f"[SKIP] Final draft scored {score}/10 after rewrite. Not committing low-quality output.")
        return 0

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    header_badge = f"> **Automated Critic Score:** `{score}/10` (Full-Depth Single-Source + Per-Concept Tavily Citations)\n\n"
    final_md = header_badge + draft_md.rstrip() + "\n"

    TEARDOWNS_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"{date_str}-{slugify(winner['title'])}.md"
    out_path = TEARDOWNS_DIR / filename
    out_path.write_text(final_md, encoding="utf-8")

    seen_urls.append(winner["url"])
    save_seen_urls(seen_urls)
    update_readme_index(f"teardowns/{filename}", winner["title"], date_str, score)

    print(f"[Station 5] Saved full-depth teardown to {out_path} ({len(final_md)} chars, Critic Score: {score}/10)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
