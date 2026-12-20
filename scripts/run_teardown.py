#!/usr/bin/env python3
"""
Automated 5-Station Threat Research R&D Pipeline (v3 — Self-Auditing)
Fixes every issue discovered in the v2 GitHub teardown audit:
  1. Removes silent truncation (120k char cap instead of 35k / 20k)
  2. Extracts structured headings + preserves <pre>/<code> blocks cleanly
  3. Fixes corrupted Atom XML namespaces (so Project Zero & Atom feeds parse)
  4. Enforces exhaustive section-by-section coverage parity in Station 3
  5. Adds deterministic Python gates (glossary purity, non-orphaned terms,
     section coverage, Python lab ast.parse + send_header('\\n') crash guard,
     verification command check, spaced recall check) that CAP critic score <= 6
     if any critical check fails (eliminates rubber-stamp 10/10s)
  6. Excludes the primary source domain from Tavily external explainers
  7. Extracts the previous teardown's actual 2 Blind Recall questions
"""

import ast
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

ATOM_NS = "{http://www.w3.org/2005/Atom}"

PRIMARY_RSS_FEEDS = [
    # Pillar 1: Cloud & AI / Agentic Security
    "https://www.wiz.io/blog/tag/research/rss",
    "https://blog.trailofbits.com/feed/",
    "https://embracethered.com/blog/index.xml",
    # Pillar 2: Threat Intel, Mandiant / FLARE & GTIG
    "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
    "https://blog.sekoia.io/feed/",
    "https://unit42.paloaltonetworks.com/feed/",
    "https://www.huntress.com/blog/rss.xml",
    "https://redcanary.com/blog/feed/",
    # Pillar 3: Zero-Day, Protocol & Edge Exploitation
    "https://portswigger.net/research/rss",
    "https://labs.watchtowr.com/rss/",
    "https://blog.assetnote.io/feed.xml",
    "https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss",
    # Pillar 4: Full Intrusion DFIR
    "https://thedfirreport.com/feed/",
]

NOISY_TAVILY_DOMAINS = (
    "kitploit.com",
    "exploit-db.com",
    "vuldb.com",
    "opencve.io",
    "cvedetails.com",
    "cxsecurity.com",
)

IGNORED_HEADINGS = {
    "conclusion",
    "summary",
    "references",
    "further reading",
    "mitigations",
    "remediation",
    "disclosure timeline",
    "timeline",
    "acknowledgements",
    "acknowledgments",
    "credits",
    "about the author",
    "related posts",
    "comments",
}

MAX_CANDIDATES_TO_VET = 16
MIN_CRITIC_SCORE = 8
MAX_ARTICLE_CHARS = 120000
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


def normalize_domain(url: str) -> str:
    netloc = urlparse(url).netloc.lower()
    return netloc[4:] if netloc.startswith("www.") else netloc


def get_previous_teardown_context() -> Tuple[bool, str]:
    """Return (has_previous, formatted_context_with_actual_questions)."""
    if not TEARDOWNS_DIR.exists():
        return False, "None yet (this is the first teardown in the repo)."
    md_files = sorted(TEARDOWNS_DIR.glob("*.md"), reverse=True)
    if not md_files:
        return False, "None yet (this is the first teardown in the repo)."

    latest = md_files[0]
    try:
        content = latest.read_text(encoding="utf-8")
        lines = content.splitlines()
        title_line = next(
            (l.lstrip("# ").strip() for l in lines[:20] if l.startswith("# ")),
            latest.stem,
        )
        # Extract the ENTIRE Today's 2 Questions block (questions + <details> answers verbatim)
        recall_match = re.search(
            r"##\s*5\.\s*Blind Recall Check(.*?)(?=\n##\s|\n---\n|$)",
            content,
            flags=re.DOTALL | re.IGNORECASE,
        )
        verbatim_qa = "(No prior questions found; prompt recall of the core primitive.)"
        if recall_match:
            sec = recall_match.group(1)
            marker_idx = sec.lower().find("today's 2 questions")
            verbatim_qa = sec[marker_idx:].strip() if marker_idx != -1 else sec.strip()
        return (
            True,
            f"Title: {title_line} (file: teardowns/{latest.name})\n{verbatim_qa}",
        )
    except Exception:
        return True, f"teardowns/{latest.name}"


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
                print(
                    f"[WARN] Gemini rate/transient error (attempt {attempt}/{retries}). Sleeping {wait}s..."
                )
                time.sleep(wait)
            else:
                raise
    raise RuntimeError("Exceeded Gemini retry attempts")


# ---------------------------------------------------------------------------
# Fetching & Parsing (Preserving Code Blocks + Section Inventory)
# ---------------------------------------------------------------------------
def fetch_rss_candidates(seen_urls: List[str]) -> List[Dict[str, str]]:
    """Collect up to 2 unseen items per feed, then round-robin interleave so no feed starves later ones."""
    seen_set = set(seen_urls)
    buckets: List[List[Dict[str, str]]] = []

    for feed_url in PRIMARY_RSS_FEEDS:
        try:
            resp = requests.get(feed_url, headers=HEADERS, timeout=20)
            resp.raise_for_status()
            root = ET.fromstring(resp.content)
        except Exception as exc:
            print(f"[WARN] Failed to fetch feed {feed_url}: {exc}")
            continue

        items = root.findall(".//item") or root.findall(f".//{ATOM_NS}entry")
        bucket: List[Dict[str, str]] = []
        for item in items:
            if len(bucket) >= 2:
                break
            title_el = item.find("title")
            if title_el is None:
                title_el = item.find(f"{ATOM_NS}title")
            title = (title_el.text or "").strip() if title_el is not None else "Untitled"

            link_el = item.find("link")
            link = ""
            if link_el is not None:
                link = (link_el.text or "").strip() or link_el.attrib.get("href", "").strip()
            else:
                atom_link = item.find(f"{ATOM_NS}link")
                if atom_link is not None:
                    link = atom_link.attrib.get("href", "").strip()

            if not link or link in seen_set:
                continue

            desc_el = item.find("description")
            if desc_el is None:
                desc_el = item.find(f"{ATOM_NS}summary")
            summary = ""
            if desc_el is not None and desc_el.text:
                summary = BeautifulSoup(desc_el.text, "html.parser").get_text(" ", strip=True)[:800]

            bucket.append(
                {
                    "title": title,
                    "url": link,
                    "source_domain": normalize_domain(link),
                    "summary": summary,
                }
            )
        if bucket:
            buckets.append(bucket)

    interleaved: List[Dict[str, str]] = []
    for slot in range(2):
        for bucket in buckets:
            if slot < len(bucket):
                interleaved.append(bucket[slot])
    return interleaved[:MAX_CANDIDATES_TO_VET]


def fetch_article_bundle(url: str) -> Dict[str, object]:
    """Fetch article while preserving fenced code blocks and extracting section headings."""
    resp = requests.get(url, headers=HEADERS, timeout=25)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")

    for tag in soup(["script", "style", "noscript", "nav", "footer"]):
        tag.decompose()

    article = soup.find("article") or soup.find("main") or soup.body or soup

    # Extract page <h1> title for accurate naming on MANUAL_URL runs
    h1_el = soup.find("h1")
    page_title = re.sub(r"\s+", " ", h1_el.get_text(" ", strip=True)).strip() if h1_el else ""

    # Extract technical section headings for coverage parity auditing
    headings: List[str] = []
    for h in article.find_all(["h2", "h3"]):
        htxt = re.sub(r"\s+", " ", h.get_text(" ", strip=True)).strip()
        if not htxt or len(htxt) < 3 or len(htxt) > 120:
            continue
        if htxt.lower() in IGNORED_HEADINGS:
            continue
        if htxt not in headings:
            headings.append(htxt)

    # Preserve <pre> blocks as Markdown fences before flattening text
    pre_count = 0
    for pre in article.find_all("pre"):
        code_text = pre.get_text()
        if code_text.strip():
            pre_count += 1
            stripped_code = code_text.strip("\n")
            fenced = f"\n\n```\n{stripped_code}\n```\n\n"
            pre.replace_with(soup.new_string(fenced))

    raw_text = article.get_text("\n", strip=False)
    cleaned = re.sub(r"[ \t]+\n", "\n", raw_text)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    was_truncated = len(cleaned) > MAX_ARTICLE_CHARS

    return {
        "text": cleaned[:MAX_ARTICLE_CHARS],
        "headings": headings,
        "pre_count": pre_count,
        "char_count": len(cleaned),
        "was_truncated": was_truncated,
        "page_title": page_title,
    }


def fetch_tavily_explainers(title: str, winner_url: str) -> str:
    """Fetch official docs / external explainers via Tavily, strictly excluding primary domain."""
    if not TAVILY_API_KEY:
        print("[WARN] TAVILY_API_KEY not set; skipping open-web explainer search.")
        return "[]"
    try:
        tavily = TavilyClient(api_key=TAVILY_API_KEY)
        query = f"{title} official documentation architecture explanation"
        res = tavily.search(query=query, max_results=8, search_depth="basic")
        results = res.get("results", [])
        winner_domain = normalize_domain(winner_url)
        slim = []
        for r in results:
            url = (r.get("url") or "").strip()
            if not url:
                continue
            domain = normalize_domain(url)
            # Exclude the primary source URL AND its entire domain
            if url.rstrip("/") == winner_url.rstrip("/") or domain == winner_domain:
                continue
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
# Deterministic Python Self-Audit Gates (Runs Before & After Critic)
# ---------------------------------------------------------------------------
def extract_section(md: str, header_pattern: str) -> str:
    match = re.search(
        rf"({header_pattern}.*?)(?=\n##\s|\Z)",
        md,
        flags=re.DOTALL | re.IGNORECASE,
    )
    return match.group(1) if match else ""


def extract_glossary_terms(draft_md: str) -> List[str]:
    """Parse bolded terms from the Foundational Glossary block."""
    match = re.search(
        r"Foundational Glossary[^\n]*\n(.*?)(?=\n---|\n##\s|\Z)",
        draft_md,
        flags=re.DOTALL | re.IGNORECASE,
    )
    if not match:
        return []
    block = match.group(1)
    terms: List[str] = []
    for line in block.splitlines():
        m = re.match(r"^\s*[-*]\s*\*\*([^*:]+?)\s*:?\*\*", line)
        if m:
            term = m.group(1).strip().rstrip(":")
            if term:
                terms.append(term)
    return terms


def _term_variants(term: str) -> List[str]:
    """Match 'Content Security Policy (CSP)' via full name or acronym inside parens."""
    variants = [term.lower()]
    paren = re.search(r"\(([^)]+)\)", term)
    if paren:
        variants.append(paren.group(1).strip().lower())
    base = re.sub(r"\s*\([^)]+\)", "", term).strip().lower()
    if base and base != term.lower():
        variants.append(base)
    return [v for v in variants if len(v) >= 2]


def run_programmatic_checks(
    draft_md: str,
    article_bundle: Dict[str, object],
    has_previous_teardown: bool,
) -> Tuple[List[str], List[str]]:
    """
    Deterministic quality gate returning (critical_failures, warnings).
    Any critical failure automatically caps the critic score at <= 6 and forces REWRITE.
    """
    critical: List[str] = []
    warnings: List[str] = []

    article_text = str(article_bundle["text"])
    article_lower = article_text.lower()
    headings: List[str] = list(article_bundle["headings"])  # type: ignore[arg-type]
    pre_count = int(article_bundle["pre_count"])  # type: ignore[arg-type]

    section_2 = extract_section(draft_md, r"##\s*2\.")
    section_2_lower = section_2.lower()
    section_4 = extract_section(draft_md, r"##\s*4\.")
    section_5 = extract_section(draft_md, r"##\s*5\.")

    # 1. Glossary purity (must literally exist in article_text) & non-orphaning (must appear in Section 2)
    glossary_terms = extract_glossary_terms(draft_md)
    if not glossary_terms:
        warnings.append("Could not parse bulleted **Term:** entries in Foundational Glossary.")
    article_compact = re.sub(r"[\s-]+", "", article_lower)
    body_after_sec1 = draft_md.split("## 1.", 1)[-1].lower()
    body_compact = re.sub(r"[\s-]+", "", body_after_sec1)

    for term in glossary_terms:
        variants = _term_variants(term)
        if not any(
            v in article_lower or re.sub(r"[\s-]+", "", v) in article_compact
            for v in variants
        ):
            critical.append(
                f"GLOSSARY BLEED: Term '{term}' does not literally appear in the primary article text."
            )
        if not any(
            v in body_after_sec1 or re.sub(r"[\s-]+", "", v) in body_compact
            for v in variants
        ):
            warnings.append(
                f"Glossary term '{term}' appears in the article but wasn't reused in the teardown body."
            )

    # 2. Section coverage parity (checks extracted H2/H3 headings appear in draft)
    missing_headings: List[str] = []
    for h in headings:
        words = [w for w in re.findall(r"[a-zA-Z0-9_-]{4,}", h.lower()) if w not in {"with", "from", "that", "this", "into", "using", "what", "when", "your", "over", "more"}]
        if not words:
            continue
        hits = sum(1 for w in words if w in section_2_lower)
        if hits / len(words) < 0.5:
            missing_headings.append(h)
    if headings and len(missing_headings) > max(1, int(len(headings) * 0.25)):
        critical.append(
            f"DROPPED SECTIONS: {len(missing_headings)}/{len(headings)} primary article headings appear missing from Section 2: "
            + "; ".join(missing_headings[:8])
        )
    elif missing_headings:
        warnings.append(
            "Possible omitted sub-section(s): " + "; ".join(missing_headings[:5])
        )

    # 3. Verbatim artifact density
    draft_fences = re.findall(r"```[\s\S]*?```", section_2)
    if pre_count >= 3 and len(draft_fences) < min(3, pre_count):
        critical.append(
            f"STRIPPED ARTIFACTS: Primary article has {pre_count} code/HTTP blocks, but Section 2 only includes {len(draft_fences)} fenced block(s)."
        )

    # 4. Safe Personal-Mac Lab static safety & syntax check
    if "python" in section_4.lower():
        if re.search(r"send_header\([^)]*\\n", section_4):
            critical.append(
                "BROKEN LAB: Section 4 calls Python `send_header()` with a raw `\\n`, which raises ValueError in Python 3. Use raw socket bytes to simulate header injection."
            )
        # Validate standalone python code blocks
        for block in re.findall(r"```(?:python|py)\s*\n([\s\S]*?)```", section_4):
            try:
                ast.parse(block)
            except SyntaxError as exc:
                critical.append(f"BROKEN LAB SYNTAX: Python block failed ast.parse: {exc}")
    if section_4 and not re.search(r"\b(curl|devtools|console|fetch\(|open\s+http)", section_4, re.IGNORECASE):
        critical.append(
            "INCOMPLETE LAB: Section 4 is missing an explicit verification command (e.g., `curl -i` or DevTools step)."
        )

    # 5. Spaced recall honesty check
    if has_previous_teardown and "first teardown" in section_5.lower():
        critical.append(
            "BROKEN SPACED RECALL: Previous teardown exists in teardowns/, yet Section 5 says 'First teardown'."
        )

    return critical, warnings


# ---------------------------------------------------------------------------
# LLM Stations
# ---------------------------------------------------------------------------
def station_2_vet_candidates(
    client: genai.Client, candidates: List[Dict[str, str]]
) -> Optional[Dict[str, str]]:
    prompt = f"""You are a senior threat researcher acting as a strict editorial gatekeeper.
Evaluate these candidate articles and pick ONLY ONE article that is genuine primary technical research.

AUTO-REJECT rules:
- Reject vendor product launches or feature announcements (e.g., "Introducing...", "Announcing...", "Top re:Invent Announcements", pricing/roadmap posts).
- Reject CVE news recaps, patch advisories, press releases, "threat landscape" summaries, or surface-level write-ups without payloads, API traces, logs, or code.
- Only approve if the article is likely to contain concrete technical artifacts (commands, payloads, HTTP/TLS headers, API/audit logs, Event IDs, code/script snippets, parser quirks, or a real discovery walkthrough).

PRIORITY BOOST (prefer these modern attack surfaces when multiple candidates pass):
1. Cloud IAM / control planes, SaaS OAuth/token/identity chains, and supply-chain compromises
2. LLM / agentic tool-use exploitation (MCP, RAG, prompt injection, LLMJacking, sandbox escapes)
3. Reverse proxies / CDNs / edge infrastructure and zero-day protocol/kernel/runtime bypasses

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
    article_bundle: Dict[str, object],
    prev_teardown_ctx: str,
    critic_feedback: Optional[str] = None,
) -> str:
    feedback_block = ""
    if critic_feedback:
        feedback_block = f"""
### REVISION REQUIRED — Fix EVERY single item below:
{critic_feedback}
"""

    headings: List[str] = list(article_bundle["headings"])  # type: ignore[arg-type]
    headings_checklist = "\n".join(f"  - {h}" for h in headings) or "  - (No H2/H3 headings detected)"
    article_text = str(article_bundle["text"])

    prompt = f"""You are writing a deep, exhaustive, wire-level R&D teardown in clean GitHub-flavored Markdown.
Target reader: A cybersecurity threat researcher / detection engineer (4 YOE, personal macOS laptop, AWS/SaaS background) preparing for frontier security roles.

NON-NEGOTIABLE RULES:
1. **NO STRIPPING / EXHAUSTIVE COVERAGE:** You MUST cover EVERY technical section and primitive listed in the Primary Article Headings Checklist below in Section 2—do NOT cherry-pick 3-4 highlights and drop the rest.
2. **VERBATIM ARTIFACTS:** Keep ALL key HTTP requests, headers, payloads, commands, logs, and code snippets verbatim in fenced code blocks. Synthesize surrounding narrative crisply, never drop the wire-level bytes/requests.
3. **NO GLOSSARY BLEED OR ORPHANS:** Define 3-5 terms in the Foundational Glossary formatted as `- **Term:** definition`. Every term MUST literally appear in the article text AND MUST be actively dissected in Section 2.
4. **DETECTION-FIRST BRIDGE:** Translate the article's exact primitives into concrete log sources, fields, and hunting queries (AWS/Cloud/SaaS + macOS).
5. **DOMAIN-ADAPTIVE MAC LAB:** In Section 4, write a 15-30 line benign Python 3 script tailored to the EXACT mechanism of this report — e.g., binary header/struct parsing for OS/Windows/Linux internals, mock IAM/OAuth/MCP JSON schema validation for Cloud/AI reports, or raw socket bytes ONLY when the report itself is about HTTP/wire parsing — NEVER spawn an HTTP server unless the article itself is about HTTP. Always include an explicit verification command and a 1-line cleanup command.
6. **VERBATIM SPACED RECALL:** In Section 5's `60-Second Look Back`, copy the exact Prior Recall Questions AND `<details>` answer blocks supplied below verbatim — NEVER rewrite or guess answers from memory. Never claim "First teardown" if a previous teardown is supplied.

{feedback_block}

Primary Article Headings Checklist (EVERY technical section must appear in Section 2):
{headings_checklist}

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
* **Zero-Assumptions Context:** (3-4 plain-English lines explaining normal behavior before exploitation)
* **Foundational Glossary (Strictly From This Article):**
  - **Term 1:** concise definition.
  - **Term 2:** concise definition.
  - **Term 3:** concise definition.

---

## 1. How the Researcher Found It (The Messy Middle)
* **Seed clue:** Exact anomaly/question from the article.
* **Dead ends & gotchas:** What initially broke or stalled.
* **Breakthrough pivot:** Exact observation or test that exposed the flaw.

## 2. Line-by-Line Wire-Level Dissection (Strictly From This Report)
Cover EVERY technical heading from the checklist above. Keep artifacts verbatim in fenced blocks. Under each artifact:
* **Under the hood:** Plain-English breakdown of every key token, flag, header, or API call.
* **Trust boundary broken:** Exact design assumption exploited.

## 3. Cross-Platform Detection & Hunting Bridge
* **AWS / Cloud / SaaS Telemetry:** Concrete log sources, fields, query parameters, or headers to hunt.
* **macOS / Local Endpoint Mapping:** How this same primitive surfaces locally on macOS (use macOS-native tooling like `dtrace`, `pflog`, `osquery`, or Unified Logging — do NOT cite Linux-only tools like `bpftrace` on macOS).
* **Starter Detection Rule (Validate in Lab Before Publishing):** Provide one compact, runnable starter rule directly tied to the article's core artifact — pick the best fit: **Sigma YAML**, **AWS CloudTrail / Athena SQL**, **Google SecOps YARA-L**, or **osquery SQL** (clearly marked as an unvalidated starter draft).

## 4. Safe Personal-Mac Lab (5-10 Min)
* **Run locally:** fenced command block (benign localhost-only simulation).
* **Verify in terminal / DevTools:** explicit `curl -i` or browser step.
* **What to look for:** exact output proving the mechanism.
* **1-line cleanup:** exact command to stop the server and remove temp files.

## 5. Blind Recall Check
* **60-Second Look Back:** Ask the prior teardown's exact recall questions supplied above (or write "First teardown — no prior recall yet." ONLY if none was supplied).
* **Today's 2 Questions:** Two `2 + 2 -> 4` questions strictly answerable from Section 2 above, each with a collapsible `<details><summary>Reveal Answer</summary>...</details>`.
"""
    return call_gemini_with_retry(client, prompt, temperature=0.2)


def station_4_independent_critic(
    client: genai.Client,
    winner: Dict[str, str],
    article_bundle: Dict[str, object],
    draft_md: str,
    tavily_results_json: str,
    prog_critical: List[str],
    prog_warnings: List[str],
    prev_teardown_ctx: str = "",
) -> Tuple[int, str, str]:
    article_text = str(article_bundle["text"])
    headings: List[str] = list(article_bundle["headings"])  # type: ignore[arg-type]

    prog_report = "None"
    if prog_critical or prog_warnings:
        lines = [f"- [CRITICAL] {c}" for c in prog_critical] + [
            f"- [WARN] {w}" for w in prog_warnings
        ]
        prog_report = "\n".join(lines)

    prompt = f"""You are a skeptical staff security researcher reading this teardown draft for the VERY FIRST TIME.

Automated Python Pre-Audit Findings (treat EVERY CRITICAL finding as an automatic failure):
{prog_report}

Primary Article Headings Checklist:
{json.dumps(headings, indent=2)}

Do TWO jobs:
1. **Strict Quality Audit (Score 1-10):**
   - **Coverage Parity (CRITICAL):** Did Section 2 cover EVERY technical heading and include verbatim payloads/requests/headers from the article? Deduct heavily for ANY dropped section or prose-only summary where the source had concrete artifacts.
   - **Glossary Purity & Non-Orphaning (CRITICAL):** Every glossary term must literally exist in the article AND be dissected in Section 2.
   - **Practical Lab Check:** Verify the Mac lab runs cleanly on macOS Python 3 (no raw `\\n` in `send_header()`), includes an explicit `curl`/DevTools verification step, and has a safe 1-line cleanup.
   - **Recall Consistency:** Check ONLY **Today's 2 Questions** against Section 2 of THIS draft. The **60-Second Look Back** is intentionally sourced from the Previous Teardown below — NEVER flag it as hallucination or cross-article bleed.

Previous Teardown (allowed ONLY inside Section 5 "60-Second Look Back"):
{prev_teardown_ctx}

2. **Supplemental External Explainers (From Tavily Search Results ONLY):**
   Pick 1-2 high-signal external references from the verified Tavily JSON below (NEVER link the primary source URL or domain, NEVER invent URLs).

Primary Article URL: {winner["url"]}
Primary Article Text:
{article_text}

Tavily Open-Web Search Results JSON:
{tavily_results_json}

Draft Markdown to Critique:
{draft_md}

Respond with ONLY valid JSON:
{{
  "score": 1 to 10 integer,
  "verdict": "PASS" or "REWRITE",
  "critique": "Specific bullet points of every dropped section, missing payload, broken lab step, or leaked term.",
  "supplemental_explainers_md": "Markdown section titled '## 6. Supplemental External Explainers (Tavily Open-Web)' with 1-2 bullet points using verified external URLs from the Tavily JSON above, or empty string if none are relevant."
}}
"""
    raw = call_gemini_with_retry(client, prompt, temperature=0.1)
    result = extract_json(raw)
    score = int(result.get("score", 0))
    critique = result.get("critique", "")
    explainers = result.get("supplemental_explainers_md", "").strip()

    # Deterministic Markdown link enforcement for Section 6 (Tavily External Explainers)
    if explainers and not re.search(r"\[[^\]]+\]\(https?://[^)]+\)", explainers):
        try:
            tavily_items = json.loads(tavily_results_json) if tavily_results_json else []
            if tavily_items:
                bullets = [
                    f"- [{item.get('title', 'External Reference').strip()}]({item.get('url', '').strip()}) — {(item.get('content', '') or '').strip()[:180]}..."
                    for item in tavily_items[:2]
                    if item.get("url")
                ]
                if bullets:
                    explainers = "## 6. Supplemental External Explainers (Tavily Open-Web)\n\n" + "\n".join(bullets)
        except Exception:
            pass

    # HARD ENFORCEMENT: LLM cannot rubber-stamp past deterministic Python failures
    if prog_critical:
        score = min(score, 6)
        critique = (
            "PYTHON GATE FAILURES:\n"
            + "\n".join(f"- {c}" for c in prog_critical)
            + ("\n\nCRITIC NOTES:\n" + critique if critique else "")
        )

    print(
        f"[Pass 3 Critic] final_score={score}/10 | prog_critical={len(prog_critical)} | critique={critique[:250]}"
    )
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
    has_prev, prev_ctx = get_previous_teardown_context()
    print(f"[Context] has_previous={has_prev} | {prev_ctx.splitlines()[0]}")

    manual_url = os.environ.get("MANUAL_URL", "").strip()
    if manual_url:
        print(f"[Manual Trigger] Skipping RSS/Vetter for: {manual_url}")
        winner = {
            "title": "Manual Submission",
            "url": manual_url,
            "source_domain": normalize_domain(manual_url),
            "summary": "",
        }
    else:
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
    article_bundle = fetch_article_bundle(winner["url"])
    if manual_url and winner["title"] == "Manual Submission":
        extracted_title = str(article_bundle.get("page_title") or "").strip()
        if extracted_title:
            winner["title"] = extracted_title
        elif article_bundle.get("headings"):
            winner["title"] = str(article_bundle["headings"][0])
    print(
        f"[Fetch] chars={article_bundle['char_count']} truncated={article_bundle['was_truncated']} "
        f"headings={len(article_bundle['headings'])} pre_blocks={article_bundle['pre_count']}"
    )

    print("[Station 3] Writing exhaustive teardown draft...")
    time.sleep(5)
    draft_md = station_3_write_draft(client, winner, article_bundle, prev_ctx)

    print("[Station 4] Running Python self-audit + Tavily search + Independent Critic...")
    tavily_json = fetch_tavily_explainers(winner["title"], winner["url"])
    prog_critical, prog_warnings = run_programmatic_checks(draft_md, article_bundle, has_prev)
    time.sleep(5)
    score, critique, explainers_md = station_4_independent_critic(
        client, winner, article_bundle, draft_md, tavily_json, prog_critical, prog_warnings, prev_ctx
    )

    if score < MIN_CRITIC_SCORE:
        print(f"[INFO] Score {score}/10 below threshold ({MIN_CRITIC_SCORE}/10). Running 1 rewrite pass...")
        time.sleep(5)
        draft_md = station_3_write_draft(
            client, winner, article_bundle, prev_ctx, critic_feedback=critique
        )
        prog_critical, prog_warnings = run_programmatic_checks(draft_md, article_bundle, has_prev)
        time.sleep(5)
        score, critique, explainers_md = station_4_independent_critic(
            client, winner, article_bundle, draft_md, tavily_json, prog_critical, prog_warnings, prev_ctx
        )

    if score < MIN_CRITIC_SCORE:
        print(f"[SKIP] Final draft scored {score}/10 after rewrite. Not committing low-quality output.")
        return 0

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    header_badge = f"> **Automated Critic Score:** `{score}/10` (Python-Gated Single-Source + Tavily Open-Web)\n\n"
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