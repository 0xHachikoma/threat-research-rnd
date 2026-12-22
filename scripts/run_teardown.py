#!/usr/bin/env python3
"""
Automated Threat Research R&D Pipeline (v6 — NotebookLM-Style Annotated Deep-Dive)
Core principle: NEVER strip down the primary article into a cheap summary.
Every section, code block, detour, and limitation is preserved in full and
supplemented with verified, inline-cited official documentation fetched via Tavily.

Upgrades in v6:
  1. Station 2.5 (Concept Gap Finder): extracts 3-5 non-obvious technical concepts
     from the primary article and fetches authoritative official docs for EACH concept
     via Tavily (no generic title search; zero unrelated GitHub collisions).
  2. Strict grounding / zero-hallucination URL guard: verifies every inline URL in
     the final teardown matches either the primary report or a fetched Tavily doc.
  3. Anti-summary depth gate: flags CRITICAL if Section 2 prose is compressed below
     45% of a substantial source article's prose word count, or if multiple code
     blocks are dumped back-to-back with no explanation between them.
  4. Cleaner, human-readable prose: drops robotic per-snippet "Trust boundary broken:"
     filler, keeps step-by-step plain-English walkthroughs + inline source citations.
  5. Fixed Section 4 Lab guard: rejects ` ```cat << 'EOF' ` broken fence tags and
     pointless `while True: time.sleep` loops on one-shot non-server scripts.
  6. Expanded marketing/CTA heading filter so vendor posts don't false-fail coverage.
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
    # Pillar 1: Cloud, Supply Chain & AI / Agentic Security
    "https://www.wiz.io/blog/tag/research/rss",
    "https://blog.trailofbits.com/feed/",
    "https://embracethered.com/blog/index.xml",
    "https://socket.dev/api/blog/feed.atom",
    # Pillar 2: Threat Intel, Mandiant / FLARE, GTIG & macOS Internals
    "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
    "https://objective-see.com/rss.xml",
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

# Authoritative technical documentation domains ONLY.
# NOTE: bare github.com is intentionally EXCLUDED to stop unrelated repo keyword collisions
# (e.g., lokori/heartbreaker fuzzer appearing on an Objective-See Heartbreaker ransomware post).
PREFERRED_TAVILY_DOMAINS = (
    "docs.kernel.org",
    "kernel.org",
    "learn.microsoft.com",
    "developer.apple.com",
    "support.apple.com",
    "docs.aws.amazon.com",
    "cloud.google.com",
    "portswigger.net",
    "owasp.org",
    "rfc-editor.org",
    "datatracker.ietf.org",
    "man7.org",
    "arxiv.org",
    "developer.mozilla.org",
    "chromium.org",
    "cwe.mitre.org",
    "attack.mitre.org",
    "nvd.nist.gov",
    "csrc.nist.gov",
    "nist.gov",
    "docs.python.org",
    "python.org",
    "doc.rust-lang.org",
    "docs.rs",
    "envoyproxy.io",
    "objective-see.org",
)

NOISY_TAVILY_DOMAINS = (
    "kitploit.com",
    "exploit-db.com",
    "vuldb.com",
    "opencve.io",
    "cvedetails.com",
    "cxsecurity.com",
    "icertglobal.com",
    "openattacks.ai",
    "vibeincidents.com",
    "geeksforgeeks.org",
    "tutorialspoint.com",
    "medium.com",
    "linkedin.com",
    "reddit.com",
    "x.com",
    "twitter.com",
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
    "related research",
    "comments",
    "support us",
    "newsletter",
    "get a demo",
    "request a demo",
    "contact us",
    "subscribe",
}

IGNORED_HEADING_PATTERNS = (
    r"^how\s+\w+\s+(helps|protects|secures|prevents|detects)",
    r"^(get|book|request|schedule)\s+a?\s*demo",
    r"^(try|explore|learn\s+more|sign\s*up)",
    r"^related\s+(posts|articles|research|reading)",
    r"^about\s+(the\s+author|\w+\s+research)",
    r"(?:^|\W)(support(\s+us)?|donate|patreon|sponsors?|buy\s+me\s+a\s+coffee)\s*$",
)

TAG_RULES: List[Tuple[str, Tuple[str, ...]]] = [
    ("#ai-security", ("llm", "agent", "mcp", "prompt injection", "copilot", "rag", "ollama", "litellm", "model context")),
    ("#supply-chain", ("supply chain", "npm", "pypi", "package", "typosquat", "dependency", "ci/cd", "github actions")),
    ("#cloud-iam", ("aws", "s3", "iam", "oauth", "token", "cloudtrail", "azure", "gcp", "control plane", "kubernetes")),
    ("#macos", ("macos", "darwin", "tcc", "xpc", "mach-o", "launchd", "objective-see", "dylib")),
    ("#kernel", ("kernel", "kasan", "ebpf", "rss", "ip_options", "bpftrace", "use-after-free", "fragmentation")),
    ("#windows-internals", ("pe header", "ntcreatesection", "win32", "etw", "powershell", "active directory", "lsass", "dll")),
    ("#web-edge", ("http", "header", "csp", "xss", "ssrf", "envoy", "akamai", "varnish", "crlf", "cache poisoning")),
]

MAX_CANDIDATES_TO_VET = 16
MIN_CRITIC_SCORE = 8
MAX_ARTICLE_CHARS = 120000
MAX_CONCEPTS_TO_RESEARCH = 5
MIN_DEPTH_RATIO = 0.45  # Section 2 prose words / source prose words for articles >= 1000 words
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


def _resolve_latest_teardown_path() -> Optional[Path]:
    if not TEARDOWNS_DIR.exists():
        return None
    if README_FILE.exists():
        readme = README_FILE.read_text(encoding="utf-8")
        marker = "<!-- TEARDOWN_INDEX -->"
        if marker in readme:
            after = readme.split(marker, 1)[1]
            m = re.search(r"\((teardowns/[^)\s]+\.md)\)", after)
            if m:
                candidate = REPO_ROOT / m.group(1)
                if candidate.exists():
                    return candidate
    md_files = list(TEARDOWNS_DIR.glob("*.md"))
    if not md_files:
        return None
    return max(md_files, key=lambda p: (p.stat().st_mtime, p.name))


def get_previous_teardown_context() -> Tuple[bool, str]:
    latest = _resolve_latest_teardown_path()
    if not latest:
        return False, "None yet (this is the first teardown in the repo)."

    try:
        content = latest.read_text(encoding="utf-8")
        lines = content.splitlines()
        title_line = next(
            (l.lstrip("# ").strip() for l in lines[:25] if l.startswith("# ")),
            latest.stem,
        )
        recall_match = re.search(
            r"##\s*5\.\s*Blind Recall Check(.*?)(?=\n##\s|\n---\n|$)",
            content,
            flags=re.DOTALL | re.IGNORECASE,
        )
        verbatim_qa = "(No prior questions found; prompt recall of the core mental model.)"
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


def estimate_read_time(md: str) -> int:
    words = len(re.findall(r"\w+", md))
    return max(3, round(words / 220))


def count_prose_words(md_or_text: str) -> int:
    no_code = re.sub(r"```[\s\S]*?```", " ", md_or_text)
    no_urls = re.sub(r"https?://\S+", " ", no_code)
    return len(re.findall(r"\b[a-zA-Z]{2,}\b", no_urls))


def extract_topic_tags(title: str, md: str) -> List[str]:
    haystack = (title + " " + md[:4000]).lower()
    matched = [tag for tag, kws in TAG_RULES if any(kw in haystack for kw in kws)]
    return matched[:3] if matched else ["#threat-research"]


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


def _is_ignored_heading(heading: str) -> bool:
    low = heading.lower().strip()
    if low in IGNORED_HEADINGS:
        return True
    return any(re.search(pat, low) for pat in IGNORED_HEADING_PATTERNS)


# ---------------------------------------------------------------------------
# Fetching & Parsing
# ---------------------------------------------------------------------------
def fetch_rss_candidates(seen_urls: List[str]) -> List[Dict[str, str]]:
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
    resp = requests.get(url, headers=HEADERS, timeout=25)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")

    for tag in soup(["script", "style", "noscript", "nav", "footer"]):
        tag.decompose()

    article = soup.find("article") or soup.find("main") or soup.body or soup

    og_el = soup.find("meta", property="og:title")
    og_title = (og_el.get("content") or "").strip() if og_el else ""
    h1_el = soup.find("h1")
    h1_title = re.sub(r"\s+", " ", h1_el.get_text(" ", strip=True)).strip() if h1_el else ""
    t_el = soup.find("title")
    doc_title = re.sub(r"\s+", " ", t_el.get_text(" ", strip=True)).split("|")[0].strip() if t_el else ""
    page_title = og_title or (h1_title if h1_title.lower() not in {"background", "introduction", "overview"} else "") or doc_title or h1_title

    headings: List[str] = []
    for h in article.find_all(["h2", "h3"]):
        htxt = re.sub(r"\s+", " ", h.get_text(" ", strip=True)).strip()
        if not htxt or len(htxt) < 3 or len(htxt) > 120:
            continue
        if _is_ignored_heading(htxt):
            continue
        if htxt not in headings:
            headings.append(htxt)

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
    prose_words = count_prose_words(cleaned[:MAX_ARTICLE_CHARS])

    return {
        "text": cleaned[:MAX_ARTICLE_CHARS],
        "headings": headings,
        "pre_count": pre_count,
        "char_count": len(cleaned),
        "prose_words": prose_words,
        "was_truncated": was_truncated,
        "page_title": page_title,
    }


def _is_preferred_domain(domain: str) -> bool:
    return any(domain == p or domain.endswith("." + p) for p in PREFERRED_TAVILY_DOMAINS)


# ---------------------------------------------------------------------------
# Station 2.5: Grounded Concept Research (NotebookLM-Style Supplementation)
# ---------------------------------------------------------------------------
def station_2_5_extract_concepts(
    client: genai.Client, winner: Dict[str, str], article_bundle: Dict[str, object]
) -> List[Dict[str, str]]:
    """Identify 3-5 core technical concepts inside the article that deserve official-doc supplementation."""
    article_text = str(article_bundle["text"])[:45000]
    prompt = f"""You are a senior threat researcher preparing an annotated, NotebookLM-style deep-dive walkthrough of this article.
Target reader: 4 YOE threat hunter / detection engineer (macOS, AWS/SaaS background, non-C/C++ coder).

Identify up to {MAX_CONCEPTS_TO_RESEARCH} technical concepts, APIs, protocols, formats, or OS mechanisms ACTUALLY USED in this article that would make the article dramatically easier to grasp if supplemented with authoritative official documentation.

Examples of GREAT concept queries:
- "AES-256-GCM nonce authentication tag documentation"
- "Rust include_str macro documentation"
- "Apple Endpoint Security ES_EVENT_TYPE_NOTIFY_CLOSE documentation"
- "macOS LaunchAgent RunAtLoad plist documentation"

Examples of BAD queries (DO NOT output these):
- The malware's name alone (e.g., "Heartbreaker") — causes unrelated GitHub/blog collisions!
- Generic words like "ransomware" or "encryption"

Article Title: {winner["title"]}
Article Text (excerpt):
{article_text}

Respond with ONLY valid JSON:
{{
  "concepts": [
    {{
      "concept": "Short name of concept from the article",
      "search_query": "Specific official-documentation query (do NOT include malware nickname alone)",
      "why_it_matters": "1 sentence on what this helps the reader understand in this article"
    }}
  ]
}}
"""
    try:
        raw = call_gemini_with_retry(client, prompt, temperature=0.1)
        data = extract_json(raw)
        concepts = data.get("concepts", [])
        if not isinstance(concepts, list):
            return []
        cleaned: List[Dict[str, str]] = []
        for c in concepts[:MAX_CONCEPTS_TO_RESEARCH]:
            if isinstance(c, dict) and c.get("concept") and c.get("search_query"):
                cleaned.append(
                    {
                        "concept": str(c["concept"]).strip(),
                        "search_query": str(c["search_query"]).strip(),
                        "why_it_matters": str(c.get("why_it_matters", "")).strip(),
                    }
                )
        return cleaned
    except Exception as exc:
        print(f"[WARN] Concept extraction failed: {exc}")
        return []


def fetch_grounded_concept_docs(
    concepts: List[Dict[str, str]], winner_url: str
) -> List[Dict[str, str]]:
    """Run targeted Tavily searches per concept and keep ONLY authoritative, relevant docs."""
    if not TAVILY_API_KEY or not concepts:
        if not TAVILY_API_KEY:
            print("[WARN] TAVILY_API_KEY not set; skipping grounded concept lookups.")
        return []

    tavily = TavilyClient(api_key=TAVILY_API_KEY)
    winner_domain = normalize_domain(winner_url)
    seen_doc_urls = set()
    verified_docs: List[Dict[str, str]] = []

    for c in concepts:
        query = c["search_query"]
        concept_tokens = [
            w for w in re.findall(r"[a-zA-Z0-9_]{3,}", c["concept"].lower())
            if w not in {"the", "and", "for", "with", "from", "using", "mac", "how"}
        ]
        try:
            res = tavily.search(query=query, max_results=6, search_depth="basic")
            results = res.get("results", [])
        except Exception as exc:
            print(f"[WARN] Tavily search failed for '{c['concept']}': {exc}")
            continue

        picked = None
        for r in results:
            url = (r.get("url") or "").strip()
            if not url or url.rstrip("/") == winner_url.rstrip("/") or url in seen_doc_urls:
                continue
            domain = normalize_domain(url)
            if domain == winner_domain:
                continue
            if any(noisy in domain for noisy in NOISY_TAVILY_DOMAINS):
                continue
            if not _is_preferred_domain(domain):
                continue
            blob = ((r.get("title") or "") + " " + (r.get("content") or "")).lower()
            # Ensure actual topical overlap — blocks random keyword collisions
            if concept_tokens and not any(tok in blob for tok in concept_tokens):
                continue
            picked = {
                "concept": c["concept"],
                "why_it_matters": c["why_it_matters"],
                "title": (r.get("title") or c["concept"]).strip(),
                "url": url,
                "excerpt": (r.get("content") or "").strip()[:700],
            }
            break

        if picked:
            seen_doc_urls.add(picked["url"])
            verified_docs.append(picked)
            print(f"[Concept Doc] {picked['concept']} -> {picked['url']}")
        else:
            print(f"[Concept Doc] No authoritative match for '{c['concept']}' (skipping).")

    return verified_docs


# ---------------------------------------------------------------------------
# Deterministic Python Self-Audit Gates
# ---------------------------------------------------------------------------
def extract_section(md: str, header_pattern: str) -> str:
    match = re.search(
        rf"({header_pattern}.*?)(?=\n##\s|\Z)",
        md,
        flags=re.DOTALL | re.IGNORECASE,
    )
    return match.group(1) if match else ""


def extract_glossary_terms(draft_md: str) -> List[str]:
    match = re.search(
        r"Foundational Glossary[^\n]*\n(.*?)(?=\n---|\n##\s|\Z)",
        draft_md,
        flags=re.DOTALL | re.IGNORECASE,
    )
    if not match:
        return []
    terms: List[str] = []
    for line in match.group(1).splitlines():
        m = re.match(r"^\s*[-*]\s*\*\*([^*:]+?)\s*:?\*\*", line)
        if m:
            term = m.group(1).strip().rstrip(":")
            if term:
                terms.append(term)
    return terms


def _term_variants(term: str) -> List[str]:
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
    winner_url: str,
    verified_docs: List[Dict[str, str]],
) -> Tuple[List[str], List[str], Dict[str, object]]:
    """Deterministic anti-summary, anti-hallucination, and runnable-lab audit gates."""
    critical: List[str] = []
    warnings: List[str] = []

    article_text = str(article_bundle["text"])
    article_lower = article_text.lower()
    article_compact = re.sub(r"[\s-]+", "", article_lower)
    headings: List[str] = list(article_bundle["headings"])  # type: ignore[arg-type]
    pre_count = int(article_bundle["pre_count"])  # type: ignore[arg-type]
    src_prose_words = int(article_bundle.get("prose_words", count_prose_words(article_text)))

    section_2 = extract_section(draft_md, r"##\s*2\.")
    section_2_lower = section_2.lower()
    section_4 = extract_section(draft_md, r"##\s*4\.")
    section_5 = extract_section(draft_md, r"##\s*5\.")

    sec2_prose_words = count_prose_words(section_2)
    depth_ratio = (sec2_prose_words / src_prose_words) if src_prose_words > 0 else 1.0

    # 1. Anti-summary depth gate (never allow stripping a substantial article into a thin summary)
    if src_prose_words >= 900 and depth_ratio < MIN_DEPTH_RATIO:
        critical.append(
            f"COMPRESSED SUMMARY: Section 2 has only {sec2_prose_words} prose words vs. "
            f"{src_prose_words} in the original article ({depth_ratio:.1%}). Minimum is {MIN_DEPTH_RATIO:.1%} — "
            f"stop summarizing and walk through every detail thoroughly with supplemented explanations."
        )

    # 2. Prevent dumping multiple code blocks back-to-back without explanation between them
    stacked_blocks = re.findall(r"```\s*\n\s*```", section_2)
    if len(stacked_blocks) >= 2:
        critical.append(
            f"STACKED CODE DUMP: Section 2 dumps {len(stacked_blocks)+1} code blocks back-to-back with no plain-English explanation between them. Explain EACH block immediately underneath it."
        )

    # 3. Glossary purity (must literally appear in the primary article)
    glossary_terms = extract_glossary_terms(draft_md)
    if not glossary_terms:
        warnings.append("Could not parse bulleted **Term:** entries in Foundational Glossary.")
    for term in glossary_terms:
        variants = _term_variants(term)
        if not any(
            v in article_lower or re.sub(r"[\s-]+", "", v) in article_compact
            for v in variants
        ):
            critical.append(
                f"GLOSSARY BLEED: Term '{term}' does not literally appear in the primary article text."
            )

    # 4. Section coverage parity (marketing/CTA headings already filtered out)
    missing_headings: List[str] = []
    for h in headings:
        words = [
            w
            for w in re.findall(r"[a-zA-Z0-9_-]{4,}", h.lower())
            if w not in {"with", "from", "that", "this", "into", "using", "what", "when", "your", "over", "more"}
        ]
        if not words:
            continue
        hits = sum(1 for w in words if w in section_2_lower)
        if hits / len(words) < 0.5:
            missing_headings.append(h)
    if headings and len(missing_headings) > max(0, int(len(headings) * 0.2)):
        critical.append(
            f"DROPPED SECTIONS: {len(missing_headings)}/{len(headings)} technical headings appear missing from Section 2: "
            + "; ".join(missing_headings[:8])
        )
    elif missing_headings:
        warnings.append("Possible omitted sub-section(s): " + "; ".join(missing_headings[:5]))

    # 5. Verbatim artifact density
    draft_fences = re.findall(r"```[\s\S]*?```", section_2)
    if pre_count >= 3 and len(draft_fences) < min(3, pre_count):
        critical.append(
            f"STRIPPED ARTIFACTS: Primary article has {pre_count} code/HTTP blocks, but Section 2 only includes {len(draft_fences)} fenced block(s)."
        )

    # 6. Grounded URL integrity (NotebookLM rule: ZERO hallucinated URLs)
    allowed_urls = {winner_url.rstrip("/")}
    for d in verified_docs:
        allowed_urls.add(d["url"].rstrip("/"))
    # Allow literal URLs that appear verbatim in the source article text
    source_urls = set(re.findall(r"https?://[^\s\)\]>\"'`]+", article_text))
    allowed_urls.update(u.rstrip("/.,;") for u in source_urls)

    draft_links = re.findall(r"\[[^\]]+\]\((https?://[^)\s]+)\)", draft_md)
    fabricated_urls = []
    for u in draft_links:
        norm = u.rstrip("/.,;")
        if norm not in allowed_urls and not any(norm.startswith(a) for a in allowed_urls if len(a) > 20):
            fabricated_urls.append(u)
    if fabricated_urls:
        critical.append(
            "HALLUCINATED/UNVERIFIED URL(S): Remove or replace links not in the primary article or fetched Tavily docs: "
            + ", ".join(fabricated_urls[:5])
        )

    # 7. Safe Personal-Mac Lab checks
    if re.search(r"(?m)^[ \t]*```(?:[ \t]*(?:bash|sh|zsh|shell|python3?)?[ \t]+)?(?:cat\b|python3?\s+/tmp)", section_4):
        critical.append(
            "BROKEN FENCE TAG: Section 4 puts a shell command on the opening ``` line (e.g., ```cat << 'EOF'). Put ```bash on its own line first."
        )
    if "python" in section_4.lower():
        if re.search(r"send_header\([^)]*\\n", section_4):
            critical.append(
                "BROKEN LAB: Section 4 calls Python `send_header()` with a raw `\\n`."
            )
        has_bg_server = bool(
            re.search(r"(threading\.Thread|daemon\s*=\s*True|HTTPServer|socket\.socket.*listen)", section_4)
        )
        if not has_bg_server and re.search(r"while\s+True\s*:\s*time\.sleep", section_4):
            critical.append(
                "POINTLESS INFINITE LOOP: Section 4 is a one-shot script with no server/thread, yet loops forever with `while True: time.sleep`. Let it run, verify, and exit cleanly."
            )
        if re.search(r"daemon\s*=\s*True", section_4) and not re.search(
            r"\b(while\s+True|time\.sleep|input\(|serve_forever\(|\.join\()", section_4
        ):
            critical.append(
                "DEAD LAB: Section 4 starts a `daemon=True` thread without a blocking main-thread loop."
            )
        for block in re.findall(r"```(?:python|py)\s*\n([\s\S]*?)```", section_4):
            try:
                ast.parse(block)
            except SyntaxError as exc:
                critical.append(f"BROKEN LAB SYNTAX: Python block failed ast.parse: {exc}")
    if re.search(r'pgrep\s+-f\s+["\']?python3?\s+-c["\']?', section_4):
        critical.append(
            "UNSAFE CLEANUP: Section 4 uses bare `pgrep -f \"python3 -c\"`."
        )
    if section_4 and not re.search(
        r"\b(curl|devtools|console|fetch\(|open\s+http|python3?\s+|ls\s+)", section_4, re.IGNORECASE
    ):
        critical.append(
            "INCOMPLETE LAB: Section 4 is missing an explicit runnable verification command."
        )

    # 8. Spaced recall honesty check
    if has_previous_teardown and "first teardown" in section_5.lower():
        critical.append(
            "BROKEN SPACED RECALL: Previous teardown exists in teardowns/, yet Section 5 says 'First teardown'."
        )

    stats = {
        "src_prose_words": src_prose_words,
        "sec2_prose_words": sec2_prose_words,
        "depth_ratio": round(depth_ratio, 2),
        "verified_docs_count": len(verified_docs),
        "draft_fences": len(draft_fences),
    }
    return critical, warnings, stats


# ---------------------------------------------------------------------------
# LLM Stations
# ---------------------------------------------------------------------------
def station_2_vet_candidates(
    client: genai.Client, candidates: List[Dict[str, str]]
) -> Optional[Dict[str, str]]:
    prompt = f"""You are a senior threat researcher acting as a strict editorial gatekeeper.
Evaluate these candidate articles and pick ONLY ONE article that is genuine primary technical research.

AUTO-REJECT rules:
- Reject vendor product launches or feature announcements.
- Reject CVE news recaps, patch advisories, press releases, or surface-level write-ups without payloads, API traces, logs, or code.
- Only approve if the article contains concrete technical artifacts (commands, payloads, HTTP/TLS headers, API/audit logs, code snippets, parser quirks, or a real discovery walkthrough).

PRIORITY BOOST:
1. Cloud IAM / control planes, SaaS OAuth/token/identity chains, and supply-chain compromises
2. LLM / agentic tool-use exploitation (MCP, RAG, prompt injection, LLMJacking, sandbox escapes)
3. macOS internals, reverse proxies / CDNs / edge infrastructure, and zero-day protocol/kernel/runtime bypasses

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
    verified_docs: List[Dict[str, str]],
    critic_feedback: Optional[str] = None,
) -> str:
    feedback_block = ""
    if critic_feedback:
        feedback_block = f"""
### REVISION REQUIRED — Fix EVERY single item below (DO NOT shorten or compress Section 2; preserve or expand its technical walkthroughs, word count, and verified citations):
{critic_feedback}
"""

    headings: List[str] = list(article_bundle["headings"])  # type: ignore[arg-type]
    headings_checklist = "\n".join(f"  - {h}" for h in headings) or "  - (No H2/H3 headings detected)"
    article_text = str(article_bundle["text"])
    docs_json = json.dumps(verified_docs, indent=2)
    src_prose_words = int(article_bundle.get("prose_words", count_prose_words(article_text)))
    min_sec2_words = int(src_prose_words * MIN_DEPTH_RATIO) + 1
    target_sec2_words = max(min_sec2_words, int(src_prose_words * 0.65))

    prompt = f"""You are a senior threat researcher sitting side-by-side with the reader, walking through EVERY detail of the primary technical report below in clear, plain English — **like a NotebookLM-style annotated deep-dive**.

Target reader: A cybersecurity threat researcher (4 YOE, personal macOS laptop, AWS/SaaS background, non-C/C++ coder) who wants to **fully understand the entire article deeply** — NOT read a cheap, stripped-down summary.

ABSOLUTE RULES:
1. **NEVER STRIP OR COMPRESS THE ARTICLE (NUMERIC TARGET — STRICTLY ENFORCED):** The primary article has {src_prose_words} prose words. **Section 2 alone MUST contain at least {min_sec2_words} prose words (aim for {target_sec2_words}+ prose words excluding code blocks).** Cover EVERY technical heading, investigative detour, limitation, example output, and nuance in the Primary Article. Write natural, thorough explanations — if the original article spends 6 paragraphs walking through a mechanism (e.g., comparing two repositories, explaining a cleanup regex, walking through detection limitations), you MUST preserve and clearly unpack EVERY single step of it.
2. **ONE CODE BLOCK → IMMEDIATE PLAIN-ENGLISH WALKTHROUGH:** NEVER stack multiple code blocks back-to-back with no prose between them. Immediately after each code block or command, explain in plain English what the key lines/flags actually do and *why* the researcher cared. Do NOT add robotic `* **Trust boundary broken:**` filler under every single snippet!
3. **SUPPLEMENT WITH VERIFIED OFFICIAL DOCS (ZERO HALLUCINATIONS):**
   - Use ONLY the **Verified Concept Docs JSON** below to explain foundational concepts that the article assumes the reader already knows (inline right where the concept appears, using `[Exact Source Title](Exact URL)`!).
   - NEVER invent URLs or cite anything outside the Primary Report URL, literal URLs in the article text, or the Verified Concept Docs JSON below.
4. **STRICT SOURCE HONESTY IN SECTION 1 (Messy Middle):** Report ONLY the actual seed clue, dead ends, and pivot stated in the primary article. Never invent fake struggles.
5. **SECTION 3 (Primitive Transfer Bridge):** Keep concise — 3 crisp bullets connecting this exact pattern to **macOS**, **AWS / IAM / Cloud**, and **SaaS**. No boilerplate Sigma YAML or raw IOC dumps.
6. **SECTION 4 (Safe Personal-Mac Lab):**
   - Always put the fenced language tag alone on its line (e.g., ` ```bash ` followed on the NEXT line by `cat << 'EOF' > /tmp/lab_demo.py`).
   - Only use a background loop (`while True` / `serve_forever()`) if the lab actually runs a server/thread. For one-shot scripts (like encryption/decryption or parsing), run once, **round-trip verify** the result (e.g., encrypt AND decrypt back), and exit cleanly!
   - Prefer Python stdlib when possible, or clearly note any pip package needed in the command block.
7. **SECTION 5 (Blind Recall Check):**
   - Under `60-Second Look Back`, copy the exact Prior Recall Questions AND `<details>` answer blocks supplied below verbatim (or write `"First teardown — no prior recall yet."` ONLY if none was supplied).
   - Under `Today's 2 Questions`, write TWO cause-and-effect mechanism questions answerable from Section 2 (NO CVE/DLL/folder trivia), each with `<details><summary>Reveal Answer</summary>...</details>`.
8. **NO FAKE FLUFF IN SECTION 6:** List ONLY the verified links from **Verified Concept Docs JSON** below (omit Section 6 completely if the JSON is `[]`).

{feedback_block}

Primary Article Headings Checklist (EVERY technical heading must be thoroughly covered in Section 2):
{headings_checklist}

Verified Concept Docs JSON (NotebookLM-style grounded supplements — cite inline with `[Title](URL)`!):
{docs_json}

Previous Teardown (for Section 5 spaced recall ONLY):
{prev_teardown_ctx}

Primary Source Metadata:
- Title: {winner["title"]}
- URL: {winner["url"]}

Full Extracted Primary Article Text:
{article_text}

Output EXACTLY this Markdown structure:

# Teardown: <Exact Primary Report Title>

* **Primary Source Anchor:** <Title> — <Author/Team if stated> (<Publish Date if stated>) — [Primary Report]({winner["url"]})
* **Zero-Assumptions Context:** (4-6 clear plain-English lines setting up the world before this attack/research)
* **Reusable Mental Model:** (1 crisp, product-agnostic sentence)
* **Foundational Glossary (Strictly From This Article):**
  - **Term 1:** plain-English definition (cite inline from Verified Concept Docs if applicable).
  - **Term 2:** plain-English definition.
  - **Term 3:** plain-English definition.

---

## 1. How the Researcher Found It (The Messy Middle)
* **Seed clue:** Exact anomaly or starting point from the article.
* **Dead ends & gotchas:** What actually broke, went missing, or stalled in the article.
* **Breakthrough pivot:** Exact observation or pivot that cracked the analysis.

## 2. Complete Annotated Walkthrough (Nothing Stripped)
**Attack Chain Flow:** `Step 1 → Step 2 → Step 3 → Outcome` (specific to this report)

Walk through EVERY heading from the checklist above in order, using `### <Heading Name>` subheadings. Preserve key commands, outputs, code blocks, comparisons, and limitations verbatim — and right after EACH block, explain every non-obvious line/concept in plain English, weaving in inline `[Title](URL)` citations from the Verified Concept Docs whenever a concept needs deeper background.

## 3. Primitive Transfer Bridge
* **macOS:** 1-2 concrete lines on where this exact mechanism/mistake appears on macOS.
* **AWS / IAM / Cloud:** 1-2 concrete lines on where this shows up in cloud control planes/identities.
* **SaaS / Enterprise Apps:** 1-2 concrete lines on where this shows up in SaaS/OAuth/integrations.

## 4. Safe Personal-Mac Lab (5-10 Min)
* **Run locally:**
```bash
# Exact self-contained command writing to /tmp/lab_demo.py and running it
```
* **Verify / What to look for:** Exact output proving the mechanism works (round-trip if applicable).
* **1-line cleanup:**
```bash
rm -rf /tmp/lab_demo.py /tmp/<any_lab_dir>
```

## 5. Blind Recall Check
* **60-Second Look Back:** Exact verbatim Q&A block from the previous teardown (or "First teardown — no prior recall yet." ONLY if none was supplied).
* **Today's 2 Questions:** Two mechanism questions with `<details><summary>Reveal Answer</summary>...</details>`.
"""
    raw_md = call_gemini_with_retry(client, prompt, temperature=0.2)
    # Normalize broken opening fences like ```cat, ```bash cat, ``` cat, ```python3 /tmp
    raw_md = re.sub(
        r"(?m)^([ \t]*)```(?:[ \t]*(?:bash|sh|zsh|shell|python3?)?[ \t]+)?(cat\b.*|python3?\s+/tmp.*)",
        r"\1```bash\n\1\2",
        raw_md,
    )
    return raw_md


def station_4_independent_critic(
    client: genai.Client,
    winner: Dict[str, str],
    article_bundle: Dict[str, object],
    draft_md: str,
    verified_docs: List[Dict[str, str]],
    prog_critical: List[str],
    prog_warnings: List[str],
    stats: Dict[str, object],
    prev_teardown_ctx: str = "",
) -> Tuple[int, str]:
    article_text = str(article_bundle["text"])[:60000]
    headings: List[str] = list(article_bundle["headings"])  # type: ignore[arg-type]

    prog_report = "None"
    if prog_critical or prog_warnings:
        lines = [f"- [CRITICAL] {c}" for c in prog_critical] + [
            f"- [WARN] {w}" for w in prog_warnings
        ]
        prog_report = "\n".join(lines)

    prompt = f"""You are a ruthless, skeptical staff security researcher auditing a teardown draft.
Your job is to **REJECT cheap summaries**, hallucinated facts, and broken labs — do NOT hand out 9/10 or 10/10 for merely filling in template headings!

Quantitative Audit Stats:
{json.dumps(stats, indent=2)}

Automated Python Pre-Audit Findings (treat EVERY CRITICAL finding as an automatic failure):
{prog_report}

Primary Article Headings Checklist:
{json.dumps(headings, indent=2)}

Verified Concept Docs Used:
{json.dumps(verified_docs, indent=2)}

Previous Teardown (allowed ONLY inside Section 5 "60-Second Look Back"):
{prev_teardown_ctx}

Audit Criteria:
1. **Did it strip the article? (CRITICAL):** Did it drop real technical steps, investigative detours, comparisons, example outputs, or limitations from the Primary Article? If yes -> score <= 6 and list EXACTLY what got dropped.
2. **Does it actually teach? (CRITICAL):** After each code block, is there a genuine plain-English explanation (not robotic one-liners or stacked raw snippets)? Did it supplement hard concepts using the Verified Concept Docs with inline `[Title](URL)` citations?
3. **Zero hallucination:** Is every fact in Section 1 and Section 2 strictly supported by the Primary Article or Verified Concept Docs? (Do NOT flag Section 5 "60-Second Look Back" as cross-article bleed.)
4. **Lab usability:** Will Section 4 actually run cleanly on macOS without syntax/fence/infinite-loop bugs?

Primary Article Excerpt:
{article_text}

Draft Markdown to Audit:
{draft_md}

Respond with ONLY valid JSON:
{{
  "score": 1 to 10 integer (be strict! 9-10 ONLY if genuinely better & clearer to read than the original post),
  "verdict": "PASS" or "REWRITE",
  "critique": "Concrete bullet points listing every stripped detail, missing explanation, unsupported claim, or lab bug."
}}
"""
    raw = call_gemini_with_retry(client, prompt, temperature=0.1)
    result = extract_json(raw)
    score = int(result.get("score", 0))
    critique = str(result.get("critique", "")).strip()

    if prog_critical:
        score = min(score, 6)
        critique = (
            "PYTHON GATE FAILURES:\n"
            + "\n".join(f"- {c}" for c in prog_critical)
            + ("\n\nCRITIC NOTES:\n" + critique if critique else "")
        )

    print(
        f"[Pass 3 Critic] score={score}/10 | depth={stats['depth_ratio']:.0%} | "
        f"docs={stats['verified_docs_count']} | prog_critical={len(prog_critical)}"
    )
    return score, critique


def build_section_6_from_verified_docs(verified_docs: List[Dict[str, str]]) -> str:
    """Build Section 6 deterministically from verified Tavily docs (zero hallucinated links)."""
    if not verified_docs:
        return ""
    lines = ["## 6. Supplemental Official Sources (Grounded References)", ""]
    for d in verified_docs:
        why = f" — {d['why_it_matters']}" if d.get("why_it_matters") else ""
        lines.append(f"- **{d['concept']}:** [{d['title']}]({d['url']}){why}")
    return "\n".join(lines)


def update_readme_index(
    rel_path: str, title: str, date_str: str, score: int, draft_md: str
) -> None:
    if not README_FILE.exists():
        return
    content = README_FILE.read_text(encoding="utf-8")
    if rel_path in content:
        return
    read_mins = estimate_read_time(draft_md)
    tags = " ".join(f"`{t}`" for t in extract_topic_tags(title, draft_md))
    entry = f"- [ ] **{date_str}** — [{title}]({rel_path}) · ~{read_mins} min · {tags} *(Critic: {score}/10)*"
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
        print("[Station 1] Fetching round-robin RSS candidates across 15 primary sources...")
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
        f"[Fetch] title={winner['title']} prose_words={article_bundle['prose_words']} "
        f"headings={len(article_bundle['headings'])} pre_blocks={article_bundle['pre_count']}"
    )

    print("[Station 2.5] Extracting core concepts & fetching authoritative official docs...")
    concepts = station_2_5_extract_concepts(client, winner, article_bundle)
    verified_docs = fetch_grounded_concept_docs(concepts, winner["url"])
    print(f"[Station 2.5] {len(verified_docs)}/{len(concepts)} concept docs verified.")

    print("[Station 3] Writing full NotebookLM-style annotated teardown...")
    time.sleep(5)
    draft_md = station_3_write_draft(client, winner, article_bundle, prev_ctx, verified_docs)

    print("[Station 4] Running Python anti-summary/grounding gates + Critic...")
    prog_critical, prog_warnings, stats = run_programmatic_checks(
        draft_md, article_bundle, has_prev, winner["url"], verified_docs
    )
    time.sleep(5)
    score, critique = station_4_independent_critic(
        client, winner, article_bundle, draft_md, verified_docs, prog_critical, prog_warnings, stats, prev_ctx
    )

    if score < MIN_CRITIC_SCORE:
        print(f"[INFO] Score {score}/10 below threshold ({MIN_CRITIC_SCORE}/10). Running rewrite pass...")
        time.sleep(5)
        draft_md = station_3_write_draft(
            client, winner, article_bundle, prev_ctx, verified_docs, critic_feedback=critique
        )
        prog_critical, prog_warnings, stats = run_programmatic_checks(
            draft_md, article_bundle, has_prev, winner["url"], verified_docs
        )
        time.sleep(5)
        score, critique = station_4_independent_critic(
            client, winner, article_bundle, draft_md, verified_docs, prog_critical, prog_warnings, stats, prev_ctx
        )

    if score < MIN_CRITIC_SCORE:
        print(f"[FAIL] Final draft scored {score}/10 after rewrite (depth={stats['depth_ratio']:.0%}).")
        print(critique)
        # Exit non-zero so GitHub Actions visibly flags a rejected teardown instead of faking green!
        return 1

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    header_badge = (
        f"> **Audit:** `{score}/10` · **Depth:** `{stats['sec2_prose_words']}`/`{stats['src_prose_words']}` "
        f"prose words (`{stats['depth_ratio']:.0%}`) · **Verified concept sources:** `{len(verified_docs)}`\n\n"
    )
    final_md = header_badge + draft_md.rstrip()
    section_6 = build_section_6_from_verified_docs(verified_docs)
    if section_6:
        final_md += "\n\n---\n\n" + section_6
    final_md += "\n"

    TEARDOWNS_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"{date_str}-{slugify(winner['title'])}.md"
    out_path = TEARDOWNS_DIR / filename
    out_path.write_text(final_md, encoding="utf-8")

    seen_urls.append(winner["url"])
    save_seen_urls(seen_urls)
    update_readme_index(f"teardowns/{filename}", winner["title"], date_str, score, final_md)

    print(f"[Station 5] Saved annotated teardown to {out_path} ({score}/10, {len(verified_docs)} grounded docs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())