#!/usr/bin/env python3
"""
Automated 5-Station Threat Research R&D Pipeline (Full-Depth, No Compression)
- Model: gemini-3.5-flash-lite (configurable via GEMINI_MODEL)
- Open-Web Search: Tavily API (targeted per-concept searches, not 1 generic query)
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
MAX_HTML_CHARS = 120000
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
    """Preserve code/pre blocks cleanly while removing nav/footer boilerplate."""
    resp = requests.get(url, headers=HEADERS, timeout=25)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")
    for tag in soup(["script", "style", "noscript", "nav", "footer", "header", "aside"]):
        tag.decompose()

    # Preserve formatting inside <pre> blocks so payloads/byte sequences stay intact
    for pre in soup.find_all("pre"):
        pre.replace_with(soup.new_string(f"\n```\n{pre.get_text()}\n```\n"))

    article = soup.find("article") or soup.find("main") or soup.body or soup
    text = article.get_text("\n", strip=False)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    return text[:MAX_HTML_CHARS]


def identify_missing_basics(client: genai.Client, article_text: str) -> List[str]:
    """Ask Gemini to list 3-5 dense foundational concepts/terms a first-time reader needs explained."""
    prompt = f"""Read this primary security research article and list 3 to 5 specific technical terms,
byte-level mechanics, protocols, or foundational concepts that a first-time reader MUST understand
to fully follow the report (e.g., "carriage return CRLF byte sequence", "HTTP response splitting",
"RSS hashing IP fragmentation", "plist LaunchAgent").

Return ONLY valid JSON:
{{
  "concepts": ["specific search query 1", "specific search query 2", "specific search query 3"]
}}

Article Text (first 25k chars):
{article_text[:25000]}
"""
    raw = call_gemini_with_retry(client, prompt, temperature=0.1)
    try:
        data = extract_json(raw)
        concepts = data.get("concepts", [])
        return [str(c).strip() for c in concepts if str(c).strip()][:5]
    except Exception:
        return []


def fetch_tavily_per_concept(concepts: List[str]) -> List[Dict[str, str]]:
    """Run targeted Tavily searches—one per foundational concept—collecting verified sources."""
    if not TAVILY_API_KEY or not concepts:
        return []
    tavily = TavilyClient(api_key=TAVILY_API_KEY)
    collected: List[Dict[str, str]] = []
    seen_urls = set()

    for concept in concepts:
        try:
            res = tavily.search(
                query=f"{concept} clear explanation example",
                max_results=2,
                search_depth="basic",
            )
            for r in res.get("results", []):
                url = r.get("url", "")
                if not url or url in seen_urls:
                    continue
                seen_urls.add(url)
                collected.append(
                    {
                        "concept": concept,
                        "title": r.get("title", ""),
                        "url": url,
                        "snippet": (r.get("content", "") or "")[:600],
                    }
                )
        except Exception as exc:
            print(f"[WARN] Tavily failed for concept '{concept}': {exc}")
    return collected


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
    tavily_sources: List[Dict[str, str]],
    critic_feedback: Optional[str] = None,
) -> str:
    feedback_block = ""
    if critic_feedback:
        feedback_block = f"""
### REVISION REQUIRED — Address EVERY point from the Independent Critic below:
{critic_feedback}
"""

    prompt = f"""You are writing an EXHAUSTIVE, FULL-DEPTH technical research teardown in GitHub-flavored Markdown.
DO NOT SUMMARIZE OR COMPRESS THE REPORT. Preserve ALL technical sections, payloads, commands, byte sequences, headers, and details from the primary article—just enrich them with crystal-clear explanations so a first-time reader never gets stuck.

STRICT RULES:
1. **Zero skipped basics:** If the report mentions a carriage return (`\\r` / `0x0D`), line feed (`\\n` / `0x0A`), CRLF, header, flag, parser mode, kernel struct, or syscall—STOP and explain what it actually is at the byte/OS level in plain English with a tiny concrete example.
2. **Preserve the full report:** Mirror every major section and code/payload block from the original article verbatim. Never skip sections to save space.
3. **Inline & bottom references:** Whenever you explain a foundational concept using one of the verified Tavily sources below, cite it inline as `[Source Title](url)` AND list every source in the final `## 6. Sources & References` section. Do NOT invent URLs.
4. **No hallucinated artifacts:** Never invent commands or claims not present in the primary article or Tavily sources.

{feedback_block}

Primary Source Metadata:
- Title: {winner["title"]}
- URL: {winner["url"]}

Verified External Reference Sources (Tavily):
{json.dumps(tavily_sources, indent=2)}

Full Primary Article Text:
{article_text}

Output EXACTLY this Markdown structure:

# Full-Depth Teardown: <Exact Primary Report Title>

* **Primary Source Anchor:** <Title> — <Author/Team if stated> (<Publish Date if stated>) — [Primary Report]({winner["url"]})
* **Zero-Assumptions Context:** Plain-English explanation of what the normal tool/protocol does, why orgs run it, and its baseline behavior before the attack/bug.
* **Foundational Glossary (Read Before Diving In):** Define EVERY basic building block used in the article (e.g., byte sequences like `\\r`/`\\n`, headers, protocols, OS mechanisms) with plain-English analogies and inline links to the Tavily sources where relevant.

---

## 1. How the Researcher Found It (The Messy Middle)
* **Seed clue:** Exact anomaly or hypothesis disclosed in the article.
* **Dead ends & gotchas:** What initially broke or slowed the research down.
* **Breakthrough pivot:** The exact test or insight that exposed the flaw/mechanism.

## 2. Full Section-by-Section Wire-Level Walkthrough (No Compression)
Walk through EVERY section of the original report in order. Keep ALL verbatim code blocks, commands, HTTP requests, byte sequences, and log snippets. Under each block:
* **Under the hood:** Line-by-line, token-by-token explanation in plain English (no skipped jargon).
* **Trust boundary broken:** The exact design assumption that failed.

## 3. Cross-Platform Bridge
* **macOS Mapping:** Map the underlying primitive to macOS internals.
* **AWS / Cloud / SaaS Mapping:** Map the underlying primitive to cloud/identity systems.

## 4. Safe Personal-Mac Lab (5–10 Min)
Provide a benign, local simulation runnable on macOS Terminal or DevTools (no malware, no untrusted URLs, no real credentials).
* **Run locally:** fenced command block.
* **What to look for:** Exact output proving the mechanism.
* **1-line cleanup:** exact cleanup command.

## 5. Blind Recall Check
* **60-Second Look Back:** Quick prompt to recall the previous teardown's 2 questions.
* **Today's 2 Questions:** Two tough questions forcing `2 + 2 -> 4` reasoning with collapsible `<details><summary>Reveal Answer</summary>...</details>`.

## 6. Sources & References
List the primary report URL plus EVERY verified external URL from Tavily used above, with a 1-line note on what each source explains.
"""
    return call_gemini_with_retry(client, prompt, temperature=0.2)


def station_4_independent_critic(
    client: genai.Client,
    winner: Dict[str, str],
    article_text: str,
    draft_md: str,
) -> Tuple[int, str]:
    prompt = f"""You are a skeptical staff security researcher reading this draft for the FIRST time.
Audit it strictly on a 1-10 scale:
- **No compression:** Did it actually preserve all major sections, code blocks, and payloads from the primary article instead of writing a short summary? (Auto-score < 8 if it looks compressed or skips sections.)
- **Zero skipped basics:** Are foundational terms (like byte sequences, headers, protocol quirks, or OS primitives) explained clearly enough for a first-time reader?
- **Source & reference hygiene:** Does it include the primary URL AND a populated `## 6. Sources & References` section with real verified links?
- **Mac Lab safety & validity:** Is the local lab genuinely runnable and safe on macOS with a 1-line cleanup command?

Primary Article Text (excerpt):
{article_text[:20000]}

Draft Markdown:
{draft_md}

Respond with ONLY valid JSON:
{{
  "score": 1 to 10 integer,
  "verdict": "PASS" or "REWRITE",
  "critique": "Concrete bullet points listing any missing sections, unexplained basics, or weak references."
}}
"""
    raw = call_gemini_with_retry(client, prompt, temperature=0.1)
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


# ---------------------------------------------------------------------------
# Main Pipeline
# ---------------------------------------------------------------------------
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

    print("[Station 2.5] Identifying foundational concepts & running targeted Tavily searches...")
    time.sleep(4)
    concepts = identify_missing_basics(client, article_text)
    print(f"[INFO] Target concepts: {concepts}")
    tavily_sources = fetch_tavily_per_concept(concepts)
    print(f"[INFO] Collected {len(tavily_sources)} verified Tavily reference(s).")

    print("[Station 3] Writing FULL-DEPTH, non-compressed teardown draft...")
    time.sleep(5)
    draft_md = station_3_write_draft(client, winner, article_text, tavily_sources)

    print("[Station 4] Running Independent Reader & Critic...")
    time.sleep(5)
    score, critique = station_4_independent_critic(client, winner, article_text, draft_md)

    if score < MIN_CRITIC_SCORE:
        print(f"[INFO] Score {score}/10 below threshold ({MIN_CRITIC_SCORE}/10). Running 1 rewrite pass...")
        time.sleep(5)
        draft_md = station_3_write_draft(client, winner, article_text, tavily_sources, critic_feedback=critique)
        time.sleep(5)
        score, critique = station_4_independent_critic(client, winner, article_text, draft_md)

    if score < MIN_CRITIC_SCORE:
        print(f"[SKIP] Final draft scored {score}/10 after rewrite. Not committing low-quality output.")
        return 0

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    header_badge = f"> **Automated Critic Score:** `{score}/10` (Full-Depth Single-Source + Targeted Tavily References)\n\n"
    final_md = header_badge + draft_md.rstrip() + "\n"

    TEARDOWNS_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"{date_str}-{slugify(winner['title'])}.md"
    out_path = TEARDOWNS_DIR / filename
    out_path.write_text(final_md, encoding="utf-8")

    seen_urls.append(winner["url"])
    save_seen_urls(seen_urls)
    update_readme_index(f"teardowns/{filename}", winner["title"], date_str, score)

    print(f"[Station 5] Saved full-depth teardown to {out_path} (Critic Score: {score}/10)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
