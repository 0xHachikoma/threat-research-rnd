#!/usr/bin/env python3
"""
Valence Threat Research R&D Pipeline - v7 (Verbatim + Multi-Agent Beginner-Reader Loop)

Research-grounded design:
  - Stage 0 (Python, zero LLM): Parses the primary article into immutable sections &
    blocks (prose, code, list). 100% of the original article is preserved verbatim.
  - Stage 1 (LLM + Tavily): Concept & Doc Scout extracts non-obvious concepts and
    fetches authoritative official docs (deterministic domain + overlap verification).
  - Stage 2 (LLM, 1 small call/section): Section Annotator writes plain-English notes
    & code walkthroughs anchored to each immutable section (never rewrites the source).
  - Stage 3 (LLM): Beginner-Reader Agent (4 YOE threat researcher, AWS/SaaS, macOS,
    non-C/C++) reads original + notes and emits concrete unanswered questions keyed
    by section_id, routed to either "scout" (needs outside docs) or "annotator".
  - Stage 4 (Bounded loop, max 2 rounds, Reflexion-style memory): Resolves concrete
    questions with targeted Tavily lookups + inline Q&A notes for ONLY the affected
    section. Stops as soon as 0 blocking questions remain or after Round 2.
  - Stage 5 (LLM + CRITIC tool gate): Builds Before You Read, Glossary, Primitive
    Transfer Bridge, Safe Personal-Mac Lab, and Blind Recall Check. Retries ONLY
    Stage 5 on syntax/fence/loop errors.
  - Stage 6 (Python): Deterministic Markdown Assembler.

Local test mode (touches NO repo files, commits nothing):
  GEMINI_API_KEY=... TAVILY_API_KEY=... \\
    python3 run_teardown_v7.py --local https://objective-see.org/blog/blog_0x8A.html \\
    --out /tmp/heartbreaker_v7.md

CI / GitHub Actions mode (same env vars as v6):
  python3 run_teardown_v7.py
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup, Tag
from google import genai
from google.genai import types
from tavily import TavilyClient

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_ENV_MODEL = os.environ.get("GEMINI_MODEL", "").strip()
MODEL_NAME = _ENV_MODEL or "gemini-3.5-flash-lite"
if _ENV_MODEL:
    # Pinned mode: stay on the chosen fast model and back off on RPM limits instead of switching to slow models
    FREE_MODEL_FALLBACKS = [_ENV_MODEL]
else:
    FREE_MODEL_FALLBACKS = ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-4-hydrogen", "gemini-helium"]
_LAST_ACTIVE_MODEL = ""
_DEAD_MODELS_FILE = Path(os.environ.get("VALENCE_DEAD_MODELS_FILE", "/tmp/valence_dead_models.json"))


def _load_dead_models() -> Set[str]:
    try:
        if _DEAD_MODELS_FILE.exists():
            data = json.loads(_DEAD_MODELS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return {str(m) for m in data if m}
    except Exception:
        pass
    return set()


def _save_dead_models(dead: Set[str]) -> None:
    try:
        _DEAD_MODELS_FILE.write_text(json.dumps(sorted(dead)), encoding="utf-8")
    except Exception:
        pass


_DEAD_MODELS: Set[str] = _load_dead_models()
REPO_ROOT = Path(__file__).resolve().parent.parent
TEARDOWNS_DIR = REPO_ROOT / "teardowns"
DATA_DIR = REPO_ROOT / "data"
STATE_FILE = DATA_DIR / "seen_urls.json"
README_FILE = REPO_ROOT / "README.md"

HTTP_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}

RSS_FEEDS: List[str] = [
    "https://www.wiz.io/blog/tag/research/rss",
    "https://blog.trailofbits.com/feed/",
    "https://embracethered.com/blog/index.xml",
    "https://socket.dev/api/blog/feed.atom",
    "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v",
    "https://objective-see.com/rss.xml",
    "https://blog.sekoia.io/feed/",
    "https://unit42.paloaltonetworks.com/feed/",
    "https://www.huntress.com/blog/rss.xml",
    "https://redcanary.com/blog/feed/",
    "https://portswigger.net/research/rss",
    "https://labs.watchtowr.com/rss/",
    "https://blog.assetnote.io/feed.xml",
    "https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss",
    "https://thedfirreport.com/feed/",
]

# Authoritative documentation domains (no bare github.com to avoid random repos)
PREFERRED_TAVILY_DOMAINS: Tuple[str, ...] = (
    "developer.apple.com",
    "support.apple.com",
    "doc.rust-lang.org",
    "docs.rs",
    "docs.python.org",
    "learn.microsoft.com",
    "docs.aws.amazon.com",
    "cloud.google.com",
    "kubernetes.io",
    "datatracker.ietf.org",
    "man7.org",
    "kernel.org",
    "objective-see.org",
    "attack.mitre.org",
    "csrc.nist.gov",
    "owasp.org",
    "mdn.io",
    "developer.mozilla.org",
    "wikipedia.org",
)

IGNORED_HEADINGS = {
    "references",
    "further reading",
    "related posts",
    "recent articles",
    "related articles",
    "book a demo",
    "get the latest insights",
    "related research",
    "comments",
    "support us",
    "support",
    "newsletter",
    "get a demo",
    "request a demo",
    "contact us",
    "subscribe",
    "share this post",
}

IGNORED_HEADING_PATTERNS = (
    r"^how\s+\w+\s+(helps|protects|secures|prevents|detects)",
    r"^(get|book|request|schedule)\s+a?\s*demo",
    r"^(try|explore|learn\s+more|sign\s*up)",
    r"^related\s+(posts|articles|research|reading)",
    r"^about\s+(the\s+author|\w+\s+research)",
    r"(?:^|\W)(support(\s+us)?|donate|patreon|sponsors?|buy\s+me\s+a\s+coffee)\s*$",
)

MAX_CONCEPTS = 5
MAX_GAP_ROUNDS = 2
MAX_QUESTIONS_PER_ROUND = 6
MAX_COMPANION_RETRIES = 2
MIN_WORDS_BETWEEN_CALLS_SLEEP = 1.5

# ---------------------------------------------------------------------------
# Helpers: JSON parsing, Gemini retry, URL checks, fence normalization
# ---------------------------------------------------------------------------


def slugify(text: str, max_len: int = 48) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", text.lower()).strip("-")
    return (s[:max_len].strip("-") or "teardown")


def extract_json_payload(raw: str) -> Any:
    """Safely extracts JSON object or array from an LLM response."""
    cleaned = raw.strip()
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned)
    if fence:
        cleaned = fence.group(1).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        for opener, closer in (("{", "}"), ("[", "]")):
            start = cleaned.find(opener)
            end = cleaned.rfind(closer)
            if start != -1 and end > start:
                try:
                    return json.loads(cleaned[start : end + 1])
                except json.JSONDecodeError:
                    continue
        raise


def call_gemini(
    client: genai.Client,
    prompt: str,
    temperature: float = 0.2,
    retries: int = 4,
    base_delay: int = 10,
    json_mode: bool = False,
) -> str:
    cfg_kwargs: Dict[str, Any] = {"temperature": temperature}
    if json_mode:
        cfg_kwargs["response_mime_type"] = "application/json"
    last_exc: Optional[Exception] = None
    pinned = len(FREE_MODEL_FALLBACKS) == 1
    max_attempts = 4 if pinned else min(retries, 2)
    backoff_schedule = [15, 30, 60, 90]
    candidates = FREE_MODEL_FALLBACKS if pinned else [m for m in FREE_MODEL_FALLBACKS if m not in _DEAD_MODELS]
    if not candidates:
        candidates = list(FREE_MODEL_FALLBACKS)
    for model_id in candidates:
        for attempt in range(1, max_attempts + 1):
            try:
                resp = client.models.generate_content(
                    model=model_id,
                    contents=prompt,
                    config=types.GenerateContentConfig(**cfg_kwargs),
                )
                global _LAST_ACTIVE_MODEL
                if _LAST_ACTIVE_MODEL != model_id:
                    _LAST_ACTIVE_MODEL = model_id
                    print(f"[LLM] Active model: {model_id}", flush=True)
                return (resp.text or "").strip()
            except Exception as exc:
                last_exc = exc
                msg = str(exc)
                not_found = any(k in msg for k in ("404", "NOT_FOUND", "not found", "does not exist"))
                transient = any(
                    k in msg for k in ("429", "RESOURCE_EXHAUSTED", "503", "500", "UNAVAILABLE")
                )
                if not_found:
                    _DEAD_MODELS.add(model_id)
                    _save_dead_models(_DEAD_MODELS)
                    print(f"[WARN] Model {model_id} unavailable on this key; skipping for rest of run.", flush=True)
                    break
                daily_exhausted = any(
                    k in msg.lower()
                    for k in ("per day", "perday", "generaterequestsperday", "daily quota", "daily limit")
                )
                if daily_exhausted:
                    raise RuntimeError(f"Daily free-tier quota exhausted for {model_id}: {msg[:240]}")
                if transient:
                    if attempt < max_attempts:
                        wait = backoff_schedule[min(attempt - 1, len(backoff_schedule) - 1)] if pinned else min(base_delay, 8)
                        print(f"[WARN] {model_id} transient error ({attempt}/{max_attempts}); sleeping {wait}s...", flush=True)
                        time.sleep(wait)
                    else:
                        if not pinned:
                            _DEAD_MODELS.add(model_id)
                            _save_dead_models(_DEAD_MODELS)
                            print(f"[WARN] {model_id} hit repeated rate/capacity limits; skipping for rest of run.", flush=True)
                        break
                else:
                    raise
    if last_exc:
        raise last_exc
    raise RuntimeError("Exceeded Gemini retry attempts.")


def normalize_broken_fences(md: str) -> str:
    """Fixes opening fences like ```cat, ```bash cat, ``` cat, ```python3 /tmp."""
    return re.sub(
        r"(?m)^([ \t]*)```(?:[ \t]*(?:bash|sh|zsh|shell|python3?)?[ \t]+)?(cat\b.*|python3?\s+/tmp.*)",
        r"\1```bash\n\1\2",
        md,
    )


def has_broken_fence(md: str) -> bool:
    return bool(
        re.search(
            r"(?m)^[ \t]*```(?:[ \t]*(?:bash|sh|zsh|shell|python3?)?[ \t]+)?(?:cat\b|python3?\s+/tmp)",
            md,
        )
    )


def _clean_doc_title(title: str) -> str:
    """Keeps Tavily doc titles short and readable (strips dumped page descriptions)."""
    t = re.sub(r"\s+", " ", (title or "")).strip()
    for sep in (" ## ", " # ", " | ", " \u2014 ", " - Overview"):
        if sep in t:
            t = t.split(sep, 1)[0].strip()
    if len(t) > 70 and ". " in t:
        t = t.split(". ", 1)[0].strip()
    if len(t) > 72:
        t = t[:69].rsplit(" ", 1)[0].strip() + "..."
    return t


_TRACKING_PARAM_KEYS = {
    "source", "ref", "ref_src", "fbclid", "gclid", "mc_cid", "mc_eid",
    "wt.mc_id", "mkt_tok", "spm", "yclid", "igshid",
}


def _clean_doc_url(url: str) -> str:
    """Strips truncated Apple doc fragments, raw .md suffixes, and tracking query params."""
    from urllib.parse import parse_qsl, urlencode, urlunparse
    u = (url or "").strip()
    if "developer.apple.com/documentation/" in u and u.endswith(".md"):
        u = u[:-3]
    if "#//apple" in u and not re.search(r"#//apple_ref/doc/uid/\S+", u):
        u = u.split("#", 1)[0]
    u = u.rstrip(".,;:")
    try:
        parsed = urlparse(u)
        if parsed.query:
            kept_q = [
                (k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
                if not k.lower().startswith("utm_") and k.lower() not in _TRACKING_PARAM_KEYS
            ]
            u = urlunparse(parsed._replace(query=urlencode(kept_q)))
    except Exception:
        pass
    return u.rstrip(".,;:")


def _strip_stray_cjk(md: str) -> str:
    """Removes isolated stray CJK token glitches (e.g., '* 柏 **Why...**')."""
    return re.sub(r"(?<=\s)[\u4e00-\u9fff](?=\s)", "", md).replace("  ", " ")


def _is_ignored_heading(heading: str) -> bool:
    low = heading.strip().lower()
    if not low or low in IGNORED_HEADINGS:
        return True
    return any(re.search(pat, low) for pat in IGNORED_HEADING_PATTERNS)


def _is_preferred_domain(url: str) -> bool:
    host = urlparse(url).netloc.lower()
    return any(host == d or host.endswith("." + d) for d in PREFERRED_TAVILY_DOMAINS)


def _token_overlap_ok(concept: str, title: str, snippet: str, url: str) -> bool:
    stop = {
        "the", "and", "for", "with", "from", "into", "what", "how", "why",
        "macos", "linux", "windows", "apple", "rust", "python", "file", "files",
        "format", "system", "code", "framework", "configuration", "config",
        "overview", "documentation", "reference", "guide", "using", "about",
    }
    c_tokens = [
        t for t in re.findall(r"[a-z0-9_!-]{3,}", concept.lower()) if t not in stop
    ]
    if not c_tokens:
        c_tokens = re.findall(r"[a-z0-9_!-]{3,}", concept.lower())
    haystack = f"{title} {snippet} {url}".lower()
    hits = sum(1 for t in set(c_tokens) if t in haystack)
    return hits >= 1


def extract_allowed_urls(article_url: str, verified_docs: List[Dict[str, str]], source_urls: Set[str]) -> Set[str]:
    allowed = {article_url.rstrip("/.,;")}
    for d in verified_docs:
        if d.get("url"):
            allowed.add(d["url"].rstrip("/.,;"))
    for u in source_urls:
        allowed.add(u.rstrip("/.,;"))
    return allowed


def _extract_markdown_urls(md: str) -> List[str]:
    """Extract http(s) URLs from Markdown links supporting balanced parentheses."""
    urls: List[str] = []
    i = 0
    n = len(md)
    while i < n:
        if md[i] == "[":
            close_br = md.find("]", i + 1)
            if close_br != -1 and close_br + 1 < n and md[close_br + 1] == "(":
                url_start = close_br + 2
                if md.startswith(("http://", "https://"), url_start):
                    depth = 1
                    j = url_start
                    while j < n and depth > 0:
                        ch = md[j]
                        if ch == "(":
                            depth += 1
                        elif ch == ")":
                            depth -= 1
                        elif ch.isspace():
                            break
                        j += 1
                    if depth == 0:
                        urls.append(md[url_start : j - 1].rstrip("/.,;"))
                        i = j
                        continue
        i += 1
    return urls


def find_unverified_urls(md: str, allowed_urls: Set[str]) -> List[str]:
    bad: List[str] = []
    for u in _extract_markdown_urls(md):
        norm = u.rstrip("/.,;")
        if norm not in allowed_urls and not any(
            norm.startswith(a) for a in allowed_urls if len(a) > 20
        ):
            bad.append(u)
    return bad


def strip_unverified_links(md: str, allowed_urls: Set[str]) -> str:
    """Safely unwraps any hallucinated Markdown link to plain text while keeping valid ones.
    Supports balanced parentheses inside URLs (e.g. Microsoft Learn ms366723(v=vs.140)).
    """
    out: List[str] = []
    i = 0
    n = len(md)
    while i < n:
        if md[i] == "[":
            close_br = md.find("]", i + 1)
            if close_br != -1 and close_br + 1 < n and md[close_br + 1] == "(":
                url_start = close_br + 2
                if md.startswith(("http://", "https://"), url_start):
                    depth = 1
                    j = url_start
                    while j < n and depth > 0:
                        ch = md[j]
                        if ch == "(":
                            depth += 1
                        elif ch == ")":
                            depth -= 1
                        elif ch.isspace():
                            break
                        j += 1
                    if depth == 0:
                        label = md[i + 1 : close_br]
                        url = md[url_start : j - 1]
                        norm = url.rstrip("/.,;")
                        if norm in allowed_urls or any(norm.startswith(a) for a in allowed_urls if len(a) > 20):
                            out.append(md[i : j])
                        else:
                            out.append(label)
                        i = j
                        continue
        out.append(md[i])
        i += 1
    return "".join(out)


def _strip_line_number_gutter(code_txt: str) -> str:
    """Strips embedded syntax-highlighter line-number gutters (e.g. '1let key_str =')."""
    lines = code_txt.splitlines()
    non_empty = [ln for ln in lines if ln.strip()]
    if len(non_empty) < 3:
        return code_txt

    parsed = []
    seq_hits = 0
    expected = 1
    for ln in lines:
        m = re.match(r"^\s*(\d{1,4})(.*)$", ln)
        if m:
            num = int(m.group(1))
            rest = m.group(2)
            # Only treat as gutter if numbers count up monotonically from 1
            if num == expected:
                seq_hits += 1
                expected += 1
                # Remove only a single separator space (preserve multi-space code indentation)
                if rest.startswith(" ") and not rest.startswith("  "):
                    rest = rest[1:]
                parsed.append((True, rest))
                continue
        parsed.append((False, ln))

    # Apply only when most lines follow a 1, 2, 3... sequence
    if seq_hits >= max(3, int(len(lines) * 0.65)):
        cleaned_lines = [rest for _, rest in parsed]
        return "\n".join(cleaned_lines)
    return code_txt


def _guess_code_lang(text: str) -> str:
    low = text.lower().strip()
    if low.startswith(("% ", "$ ", "#!/bin", "file ", "codesign ", "ls ", "cat ", "strings ", "otool ", "nm ", "sudo ")):
        return "bash"
    if re.search(r"\b(fn\s+\w+|let\s+mut|use\s+aes_gcm|include_str!|Cargo\.toml)\b", text):
        return "rust"
    if re.search(r"^\s*(def\s+\w+|import\s+\w+|from\s+\w+\s+import)", text, re.M):
        return "python"
    if text.strip().startswith("<?xml") or "<plist" in low:
        return "xml"
    if re.search(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+\w+\s*(?::|\{)", text) and "condition:" in text:
        return "yara"
    if text.strip().startswith(("{", "[")) and ":" in text:
        return "json"
    return "text"


# ---------------------------------------------------------------------------
# Stage 0 - Verbatim Parser (Pure Python, ZERO LLM)
# ---------------------------------------------------------------------------


def _clean_article_title(raw_title: str) -> str:
    """Strip noisy blog site suffixes like ' | Wiz Blog' or ' · Embrace The Red'."""
    t = re.sub(r"\s+", " ", (raw_title or "").strip())
    # Strip trailing " | Site", " · Site", " - Site", " em-dash Site"
    t = re.sub(r"\s+(?:\||·|\u2014|–|-)\s+(?:[A-Z][\w\s.&-]{1,36})$", "", t).strip()
    return t or raw_title.strip()


def _extract_pre_lang(pre_el: Tag, code_txt: str) -> str:
    """Prefer explicit HTML class language (e.g. language-json, hljs sql) before guessing."""
    classes: List[str] = []
    if pre_el.get("class"):
        classes.extend(pre_el.get("class"))
    code_el = pre_el.find("code")
    if code_el and code_el.get("class"):
        classes.extend(code_el.get("class"))
    for cls in classes:
        c = str(cls).lower()
        if c.startswith("language-"):
            lang = c.split("language-", 1)[1].strip()
            if lang and lang not in ("plaintext", "none"):
                return lang
        if c.startswith("lang-"):
            lang = c.split("lang-", 1)[1].strip()
            if lang and lang not in ("plaintext", "none"):
                return lang
    skip = {"hljs", "highlight", "shiki", "chroma", "prism", "prism-code", "syntax", "sourcecode", "source-code", "code", "pre", "wrap", "nohighlight", "copy", "line-numbers", "language-text"}
    known_langs = {
        "python", "py", "bash", "sh", "shell", "zsh", "powershell", "ps1", "cmd", "bat",
        "json", "yaml", "yml", "toml", "xml", "html", "css", "js", "javascript", "ts",
        "typescript", "sql", "rust", "rs", "go", "golang", "c", "cpp", "csharp", "cs",
        "java", "kotlin", "swift", "ruby", "rb", "php", "perl", "yara", "sigma", "http",
        "ini", "diff", "markdown", "md", "text", "vb", "vbnet", "asm", "nasm", "reg",
    }
    for cls in classes:
        c = str(cls).lower().strip()
        if c in known_langs and c not in skip:
            return c
    return _guess_code_lang(code_txt)


def _inline_html_to_md(el: Tag) -> str:
    """Convert inline HTML tags (<code>, <strong>, <em>, <a>) to clean Markdown without extra spaces."""
    parts: List[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, str):
            parts.append(node)
            return
        if not isinstance(node, Tag):
            return
        name = node.name.lower()
        if name in ("script", "style", "noscript"):
            return
        if name == "br":
            parts.append(" ")
            return
        if name == "img":
            return
        if name == "code":
            inner = node.get_text("", strip=False)
            if inner:
                if "`" in inner:
                    parts.append(f"`` {inner} ``")
                else:
                    parts.append(f"`{inner}`")
            return
        if name in ("strong", "b"):
            sub: List[str] = []
            saved = parts[:]
            parts.clear()
            for child in node.children:
                walk(child)
            sub = parts[:]
            parts.clear()
            parts.extend(saved)
            inner = re.sub(r"[ \t\r\n]+", " ", "".join(sub)).strip()
            if inner:
                parts.append(f"**{inner}**")
            return
        if name in ("em", "i"):
            saved = parts[:]
            parts.clear()
            for child in node.children:
                walk(child)
            sub = parts[:]
            parts.clear()
            parts.extend(saved)
            inner = re.sub(r"[ \t\r\n]+", " ", "".join(sub)).strip()
            if inner:
                parts.append(f"*{inner}*")
            return
        if name == "a":
            href = (node.get("href") or "").strip()
            saved = parts[:]
            parts.clear()
            for child in node.children:
                walk(child)
            sub = parts[:]
            parts.clear()
            parts.extend(saved)
            inner = re.sub(r"[ \t\r\n]+", " ", "".join(sub)).strip()
            if inner and href.startswith(("http://", "https://")):
                parts.append(f"[{inner}]({href})")
            elif inner:
                parts.append(inner)
            return
        for child in node.children:
            walk(child)

    walk(el)
    txt = "".join(parts)
    txt = re.sub(r"[ \t\r\n]+", " ", txt).strip()
    # Fix stray space before punctuation introduced by inline tags
    txt = re.sub(r"\s+([,.;:!?])", r"\1", txt)
    txt = re.sub(r"\(\s+", "(", txt)
    txt = re.sub(r"\s+\)", ")", txt)
    return txt


def _de_em_dash(text: str) -> str:
    """Replace em dashes in AI-generated text only (never used on verbatim source prose)."""
    t = re.sub(r"\s*\u2014\s*", ": ", text)
    t = re.sub(r":\s*:", ":", t)
    return t


def extract_page_title(soup: BeautifulSoup, fallback_url: str) -> str:
    og = soup.find("meta", attrs={"property": "og:title"})
    if og and og.get("content"):
        t = og["content"].strip()
        if t:
            return t
    generic = {"background", "introduction", "overview", "summary", "abstract"}
    for h1 in soup.find_all("h1"):
        t = h1.get_text(" ", strip=True)
        if t and t.lower().strip() not in generic and len(t) >= 3:
            return t
    if soup.title and soup.title.string:
        t = soup.title.string.split("|")[0].split("\u2014")[0].strip()
        if t:
            return t
    h1 = soup.find("h1")
    if h1:
        t = h1.get_text(" ", strip=True)
        if t:
            return t
    return urlparse(fallback_url).path.strip("/").split("/")[-1] or "Untitled Report"


def _score_content_node(node: Tag) -> float:
    """Universal article-body scorer: favors real prose & code density over link-heavy chrome."""
    text = node.get_text(" ", strip=True)
    if len(text) < 250:
        return 0.0
    p_chars = sum(len(p.get_text(" ", strip=True)) for p in node.find_all("p"))
    pre_chars = sum(len(pre.get_text(" ", strip=True)) for pre in node.find_all("pre"))
    li_count = len(node.find_all("li"))
    a_chars = sum(len(a.get_text(" ", strip=True)) for a in node.find_all("a"))
    link_density = a_chars / max(1, len(text))
    # Penalize navigation/footer containers dominated by links
    penalty = 0.15 if link_density > 0.45 else (0.5 if link_density > 0.30 else 1.0)
    # Mild penalty if a huge wrapper holds almost no <p> tags
    if p_chars == 0 and pre_chars == 0 and li_count > 10:
        penalty *= 0.25
    return (p_chars * 1.2 + pre_chars * 1.5 + min(len(text), 20000) * 0.2) * penalty


def _find_main_container(soup: BeautifulSoup) -> Tag:
    """Pick the highest-scoring article body container across all matching candidates."""
    selectors = (
        "article, main, [role='main'], .post-content, .article-content, "
        ".entry-content, .blog-post, .prose, .content"
    )
    candidates = soup.select(selectors)
    best_node: Optional[Tag] = None
    best_score = 0.0
    for node in candidates:
        sc = _score_content_node(node)
        if sc > best_score:
            best_score = sc
            best_node = node
    if best_node is not None and best_score >= 250:
        return best_node
    # Fallback: scan top-level content divs/sections when semantic tags are missing
    for node in soup.find_all(["section", "div"]):
        cls_id = " ".join((node.get("class") or []) + [str(node.get("id") or "")]).lower()
        if any(bad in cls_id for bad in ("footer", "header", "navbar", "sidebar", "comment", "cookie", "modal")):
            continue
        sc = _score_content_node(node)
        if sc > best_score:
            best_score = sc
            best_node = node
    return best_node if (best_node is not None and best_score >= 250) else (soup.body or soup)


def _slice_article_with_llm(raw_md: str, client: Optional[genai.Client]) -> Tuple[str, str]:
    """
    Dynamic, site-agnostic article boundary slicer.
    Number every line of raw extracted Markdown, ask Gemini ONLY for JSON
    {"title": ..., "start_line": int, "end_line": int}, and slice verbatim in Python.
    Zero hardcoded navbar/footer regexes; zero text rewriting.
    """
    if client is None or not raw_md.strip():
        return "", raw_md

    lines = raw_md.splitlines()
    # Cap preview to keep the boundary call fast & cheap while covering full article lines
    numbered = [f"{i + 1}: {ln[:220]}" for i, ln in enumerate(lines)]
    numbered_txt = "\n".join(numbered)
    if len(numbered_txt) > 90000:
        head = "\n".join(numbered[:600])
        tail = "\n".join(numbered[-250:])
        numbered_txt = head + "\n... [middle lines omitted for boundary detection only] ...\n" + tail

    prompt = f"""You are a pure article-boundary detector for web pages converted to Markdown.
Do NOT summarize, rewrite, or edit any text.

Find the EXACT line numbers of the main technical article body, EXCLUDING:
- Top website chrome (navbars, menus, login/search/demo/CTA buttons, breadcrumbs)
- Publication metadata right above the body (dates, author bylines, reading time, share/AI-summary buttons, acknowledgements)
- Trailing boilerplate (references link dumps, "related posts" / recommended reading cards, newsletter signups, comments, footers)

Return ONLY valid JSON:
{{"title": "<clean article title>", "start_line": <1-based int>, "end_line": <1-based int inclusive>}}

Numbered page Markdown:
{numbered_txt}
"""
    try:
        raw_resp = call_gemini(client, prompt, temperature=0.0)
        parsed = extract_json_payload(raw_resp)
        if not isinstance(parsed, dict):
            return "", raw_md
        start_ln = int(parsed.get("start_line") or 1)
        end_ln = int(parsed.get("end_line") or len(lines))
        title = str(parsed.get("title") or "").strip()
        if 1 <= start_ln <= end_ln <= len(lines):
            sliced = "\n".join(lines[start_ln - 1 : end_ln])
            sliced_lines = [ln.strip() for ln in sliced.splitlines() if ln.strip()]
            link_bullet_lines = sum(
                1 for ln in sliced_lines
                if re.match(r"^[-*+]\s+\[[^\]]+\]\(https?://", ln)
            )
            link_bullet_ratio = link_bullet_lines / max(1, len(sliced_lines))
            raw_words = len(raw_md.split())
            sliced_words = len(sliced.split())
            # Reject obvious footer/nav slices (mostly link lists or tiny fragment of a big page)
            if sliced_words >= 80 and link_bullet_ratio < 0.55 and not (raw_words > 1200 and sliced_words < 180):
                print(
                    f"[Stage 0] Dynamic boundary slice: kept lines {start_ln}-{end_ln} of {len(lines)} "
                    f"(title={title!r}, link_bullet_ratio={link_bullet_ratio:.2f})"
                )
                return title, sliced
            print(
                f"[Stage 0] Rejected suspicious slice lines {start_ln}-{end_ln} "
                f"(words={sliced_words}/{raw_words}, link_bullet_ratio={link_bullet_ratio:.2f}); keeping full text."
            )
    except Exception as exc:
        print(f"[Stage 0] Dynamic boundary slice skipped ({exc}); using full extracted Markdown.")
    return "", raw_md


def extract_hero_image(soup: BeautifulSoup, page_url: str) -> Optional[str]:
    """Universal cover/hero image extractor (og:image, twitter:image, JSON-LD image).
    Works even when sites place the hero <picture> outside <article> or lazy-load via JS."""
    for attrs in ({"property": "og:image"}, {"property": "og:image:secure_url"}, {"name": "twitter:image"}):
        tag = soup.find("meta", attrs=attrs)
        if tag and tag.get("content"):
            cand = urljoin(page_url, tag["content"].strip())
            if _is_content_image(cand, "hero"):
                return cand
    for ld in soup.find_all("script", attrs={"type": "application/ld+json"}):
        try:
            data = json.loads(ld.string or "")
        except Exception:
            continue
        items = data if isinstance(data, list) else [data]
        for obj in items:
            if not isinstance(obj, dict):
                continue
            img = obj.get("image")
            if isinstance(img, str):
                cand = urljoin(page_url, img.strip())
                if _is_content_image(cand, "hero"):
                    return cand
            elif isinstance(img, dict) and img.get("url"):
                cand = urljoin(page_url, str(img["url"]).strip())
                if _is_content_image(cand, "hero"):
                    return cand
    return None


def _normalize_img_url(src: str) -> str:
    """Unwrap Next.js / proxy image wrappers (/_next/image?url=...) and strip volatile sizing params."""
    from urllib.parse import parse_qs, unquote
    s = (src or "").strip()
    if not s:
        return ""
    try:
        parsed = urlparse(s)
        qs = parse_qs(parsed.query)
        if ("/_next/image" in parsed.path or "/_image" in parsed.path) and "url" in qs and qs["url"]:
            inner = unquote(qs["url"][0])
            if inner.startswith(("http://", "https://")):
                s = inner
    except Exception:
        pass
    return s


def _img_dedup_key(src: str) -> str:
    norm = _normalize_img_url(src)
    return norm.split("?")[0].rstrip("/").lower()


def _is_content_image(src: str, alt: str = "") -> bool:
    s = (src or "").strip().lower()
    if not s or s.startswith("data:") or s.endswith(".svg"):
        return False
    if any(tok in s for tok in ("pixel", "1x1", "spacer", "avatar", "favicon", "gravatar", "badge", "sprite", "doubleclick", "tracking", "author", "profile")):
        return False
    # Skip tiny proxy-resized thumbnails / avatars (e.g. w=56, w=64, w=40)
    from urllib.parse import unquote
    dec = unquote(s)
    m_w = re.search(r"[?&](?:w|width)=(\d+)", dec)
    if m_w and int(m_w.group(1)) <= 96:
        return False
    if re.search(r"\b(logo|icon|avatar|headshot)\b", (alt or "").lower()):
        return False
    return s.startswith("http://") or s.startswith("https://") or s.startswith("/")


def _markdown_to_sections(
    raw_md: str,
    url: str,
    client: Optional[genai.Client] = None,
) -> Dict[str, Any]:
    """Converts extracted Markdown into the exact immutable Stage 0 section schema using dynamic LLM slicing."""
    llm_title, body_md = _slice_article_with_llm(raw_md, client)
    lines = body_md.splitlines()
    title = llm_title
    sections: List[Dict[str, Any]] = []
    current: Dict[str, Any] = {"id": "overview", "heading": "Introduction", "blocks": []}
    source_urls: Set[str] = {url}
    in_code = False
    code_lang = "text"
    code_buf: List[str] = []
    para_buf: List[str] = []
    list_buf: List[str] = []
    table_buf: List[str] = []

    def _flush_para() -> None:
        if para_buf:
            txt = " ".join(x.strip() for x in para_buf if x.strip())
            if txt:
                current["blocks"].append({"type": "prose", "text": txt})
            para_buf.clear()

    def _flush_list() -> None:
        if list_buf:
            current["blocks"].append({"type": "list", "items": list(list_buf)})
            list_buf.clear()

    def _flush_table() -> None:
        if table_buf:
            current["blocks"].append({"type": "table", "text": "\n".join(table_buf)})
            table_buf.clear()

    def _flush_sec() -> None:
        _flush_para()
        _flush_list()
        _flush_table()
        if not current["blocks"] or _is_ignored_heading(current["heading"]):
            return
        if current["id"] == "overview":
            prose_words = sum(len(b.get("text", "").split()) for b in current["blocks"] if b["type"] == "prose")
            has_code = any(b["type"] == "code" for b in current["blocks"])
            if prose_words < 25 and not has_code:
                return
        sections.append(current.copy())

    for u in re.findall(r"https?://[^\s\)\]>\"'`]+", raw_md):
        source_urls.add(u.rstrip("/.,;"))

    for ln in lines:
        if in_code:
            if ln.strip().startswith("```"):
                code_txt = _strip_line_number_gutter("\n".join(code_buf).strip("\n"))
                if code_txt.strip():
                    current["blocks"].append(
                        {"type": "code", "lang": code_lang or _guess_code_lang(code_txt), "text": code_txt}
                    )
                code_buf.clear()
                in_code = False
            else:
                code_buf.append(ln)
            continue

        fence_m = re.match(r"^```(\w*)\s*$", ln.strip())
        if fence_m:
            _flush_para()
            _flush_list()
            _flush_table()
            in_code = True
            code_lang = fence_m.group(1) or ""
            continue

        h_m = re.match(r"^(#{1,3})\s+(.*)$", ln.strip())
        if h_m:
            level = len(h_m.group(1))
            heading = re.sub(r"^(?:\*{1,2}|_{1,2})(.*?)(?:\*{1,2}|_{1,2})$", r"\1", h_m.group(2).strip()).strip()
            if level == 1 and not title:
                title = heading
                continue

            _flush_sec()
            sec_id = slugify(heading, 36)
            existing = {s["id"] for s in sections}
            if sec_id in existing:
                sec_id = f"{sec_id}-{len(sections) + 1}"
            current = {"id": sec_id, "heading": heading, "blocks": []}
            continue

        img_m = re.match(r'^!\[([^\]]*)\]\(([^\s\)]+)(?:\s+"[^"]*")?\)\s*$', ln.strip())
        if img_m:
            _flush_para()
            _flush_list()
            _flush_table()
            alt_txt, img_src = img_m.group(1).strip(), urljoin(url, img_m.group(2).strip())
            if _is_content_image(img_src, alt_txt):
                current["blocks"].append({"type": "image", "src": img_src, "alt": alt_txt or "Figure"})
            continue

        if ln.strip().startswith("|") and ln.strip().count("|") >= 2:
            _flush_para()
            _flush_list()
            table_buf.append(ln.strip())
            continue

        li_m = re.match(r"^[-*]\s+(.*)$", ln.strip())
        if li_m:
            _flush_para()
            _flush_table()
            list_buf.append(li_m.group(1).strip())
            continue

        if not ln.strip():
            _flush_para()
            _flush_list()
            _flush_table()
            continue

        _flush_list()
        _flush_table()
        para_buf.append(ln)

    _flush_sec()

    prose_words = 0
    code_count = 0
    for s in sections:
        for b in s["blocks"]:
            if b["type"] in ("prose", "quote"):
                prose_words += len(b["text"].split())
            elif b["type"] == "list":
                prose_words += sum(len(i.split()) for i in b["items"])
            elif b["type"] == "code":
                code_count += 1

    return {
        "url": url,
        "title": title or urlparse(url).path.strip("/").split("/")[-1] or "Untitled Report",
        "author": "",
        "pub_date": "",
        "sections": sections,
        "source_urls": source_urls,
        "prose_words": prose_words,
        "code_count": code_count,
    }


def parse_article_to_sections(url: str, tavily: Optional[TavilyClient] = None, client: Optional[genai.Client] = None) -> Dict[str, Any]:
    """
    Fetches the article HTML and converts it into ordered, immutable sections.
    Original prose, code blocks, and lists are preserved verbatim.
    """
    html = ""
    fetch_err: Optional[Exception] = None
    try:
        resp = requests.get(url, headers=HTTP_HEADERS, timeout=25)
        if resp.status_code in (401, 403, 406, 429, 503):
            fetch_err = requests.HTTPError(f"{resp.status_code} blocked direct fetch for {url}")
        else:
            resp.raise_for_status()
            html = resp.text
            # Detect Cloudflare JS challenge page disguised as 200
            if "cf-browser-verification" in html.lower() or "just a moment..." in html[:2000].lower():
                fetch_err = RuntimeError("Cloudflare JS challenge detected")
                html = ""
    except Exception as exc:
        fetch_err = exc

    if not html:
        if tavily is None:
            raise fetch_err or RuntimeError(f"Failed fetching {url}")
        print(f"[Stage 0] Direct fetch blocked ({fetch_err}); falling back to Tavily extract...")
        try:
            ext = tavily.extract(urls=[url], include_images=True)
        except TypeError:
            ext = tavily.extract(urls=[url])
        results = ext.get("results", []) if isinstance(ext, dict) else []
        raw_content = (results[0].get("raw_content") or "") if results else ""
        tavily_images = (results[0].get("images") or []) if results else []
        if not raw_content.strip():
            raise RuntimeError(f"Direct fetch AND Tavily extract both failed for {url}: {fetch_err}")
        parsed_art = _markdown_to_sections(raw_content, url, client=client)
        existing_srcs = {
            b["src"]
            for s in parsed_art["sections"]
            for b in s["blocks"]
            if b["type"] == "image"
        }
        extra_imgs = [
            {"type": "image", "src": u, "alt": f"Figure {idx}"}
            for idx, u in enumerate(tavily_images, 1)
            if isinstance(u, str) and u not in existing_srcs and _is_content_image(u, "")
        ]
        if extra_imgs and parsed_art["sections"]:
            parsed_art["sections"].append({
                "id": "extracted-figures",
                "heading": "Figures from Original Article",
                "blocks": extra_imgs,
            })
        return parsed_art
    soup = BeautifulSoup(html, "html.parser")

    title = extract_page_title(soup, url)

    # Extract publish date / author if available via meta tags
    author = ""
    for meta in (
        soup.find("meta", attrs={"name": "author"}),
        soup.find("meta", attrs={"property": "article:author"}),
    ):
        if meta and meta.get("content"):
            author = meta["content"].strip()
            break

    pub_date = ""
    for meta in (
        soup.find("meta", attrs={"property": "article:published_time"}),
        soup.find("meta", attrs={"name": "date"}),
    ):
        if meta and meta.get("content"):
            pub_date = meta["content"].strip()[:10]
            break

    container = _find_main_container(soup)
    try:
        from readability import Document as _ReadabilityDoc
        rd_html = _ReadabilityDoc(html).summary(html_partial=True)
        rd_soup = BeautifulSoup(rd_html, "html.parser")
        rd_words = len(rd_soup.get_text(" ", strip=True).split())
        raw_words = len(container.get_text(" ", strip=True).split())
        rd_headings = len(rd_soup.find_all(["h2", "h3"]))
        raw_headings = len([h for h in container.find_all(["h2", "h3"]) if h.get_text(" ", strip=True) and not _is_ignored_heading(h.get_text(" ", strip=True))])
        headings_ok = raw_headings < 2 or rd_headings >= max(2, int(raw_headings * 0.5))
        if rd_words >= 150 and (raw_words == 0 or rd_words >= raw_words * 0.35) and headings_ok:
            container = rd_soup
            print(f"[Stage 0] Readability extracted clean container ({rd_words} words vs raw {raw_words}, headings {rd_headings} vs {raw_headings}).")
        else:
            print(f"[Stage 0] Keeping BS4 container (readability words={rd_words}/{raw_words}, headings={rd_headings}/{raw_headings}).")
    except ImportError:
        pass
    except Exception as _exc:
        print(f"[Stage 0] Readability skipped ({_exc}); keeping BS4 container.")

    # Strip non-article chrome only
    for bad in container.select("script, style, nav, footer, header, form, noscript, .sidebar, .comments"):
        bad.decompose()

    source_urls: Set[str] = {url}
    for a in container.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("http://", "https://")):
            source_urls.add(href)

    sections: List[Dict[str, Any]] = []
    current: Dict[str, Any] = {
        "id": "overview",
        "heading": "Introduction",
        "blocks": [],
    }
    skip_section = False
    emitted_media_ids: Set[int] = set()

    def _extract_img_block(node: Any) -> Optional[Dict[str, str]]:
        img_el = node if getattr(node, "name", None) == "img" else node.find("img")
        if not img_el:
            return None
        raw_src = (img_el.get("data-src") or img_el.get("src") or "").strip()
        if not raw_src or raw_src.startswith("data:"):
            pic = img_el.find_parent("picture")
            if pic:
                src_tag = pic.find("source", srcset=True)
                if src_tag:
                    parts = [x.strip().split(" ")[0] for x in src_tag["srcset"].split(",") if x.strip()]
                    if parts:
                        raw_src = parts[-1]
        cap_txt = ""
        if getattr(node, "name", None) == "figure":
            cap = node.find("figcaption")
            if cap:
                cap_txt = cap.get_text(" ", strip=True)
        alt_txt = (img_el.get("alt") or "").strip() or cap_txt or "Figure"
        abs_src = urljoin(url, raw_src) if raw_src else ""
        if _is_content_image(abs_src, alt_txt):
            return {"type": "image", "src": abs_src, "alt": alt_txt}
        return None

    def _flush_current() -> None:
        if current["blocks"]:
            sections.append(current.copy())

    for el in container.find_all(["h1", "h2", "h3", "p", "pre", "ul", "ol", "blockquote", "figure", "img", "table", "iframe", "video"], recursive=True):
        # Avoid double-counting nested tags inside pre/blockquote/lists
        if el.find_parent("pre"):
            continue
        if el.name == "p" and el.find_parent(["li", "blockquote"]):
            continue

        if el.name in ("h1", "h2", "h3"):
            heading = el.get_text(" ", strip=True)
            if not heading:
                continue
            # Skip duplicate top title heading
            if el.name == "h1" and heading.lower() == title.lower():
                continue
            _flush_current()
            if _is_ignored_heading(heading):
                skip_section = True
                current = {"id": slugify(heading, 36), "heading": heading, "blocks": []}
            else:
                skip_section = False
                sec_id = slugify(heading, 36)
                # Ensure unique section IDs
                existing_ids = {s["id"] for s in sections}
                if sec_id in existing_ids:
                    sec_id = f"{sec_id}-{len(sections)+1}"
                current = {"id": sec_id, "heading": heading, "blocks": []}
            continue

        if skip_section:
            continue

        if el.name == "pre":
            for gutter in el.select(".lineno, .linenodiv, .line-number, .linenumber, .line-numbers-rows, .ln, .lnt, .hljs-ln-numbers, .crayon-nums, .enlighter-linenumbers"):
                gutter.decompose()
            code_txt = el.get_text("", strip=False).strip("\n")
            code_txt = _strip_line_number_gutter(code_txt)
            code_txt = re.sub(r"\n{3,}", "\n\n", code_txt)
            if code_txt.strip():
                current["blocks"].append(
                    {
                        "type": "code",
                        "lang": _extract_pre_lang(el, code_txt),
                        "text": code_txt,
                    }
                )
        elif el.name in ("ul", "ol"):
            pending_items: List[str] = []
            for li in el.find_all("li", recursive=False):
                # Pull out inline figures/images inside <li> so captions never fuse into prose
                # and figures stay directly under the step that references them.
                li_media: List[Dict[str, str]] = []
                for m_node in li.find_all(["figure", "img"], recursive=True):
                    if m_node.name == "img" and m_node.find_parent("figure") in li.find_all("figure"):
                        emitted_media_ids.add(id(m_node))
                        continue
                    emitted_media_ids.add(id(m_node))
                    for sub_img in (m_node.find_all("img") if m_node.name == "figure" else []):
                        emitted_media_ids.add(id(sub_img))
                    blk = _extract_img_block(m_node)
                    if blk:
                        li_media.append(blk)
                li_clone = BeautifulSoup(str(li), "html.parser")
                for dead in li_clone.find_all(["figure", "figcaption", "img"]):
                    dead.decompose()
                txt = _inline_html_to_md(li_clone.find("li") or li_clone).strip()
                if txt:
                    pending_items.append(txt)
                if li_media:
                    if pending_items:
                        current["blocks"].append({"type": "list", "items": pending_items})
                        pending_items = []
                    for mb in li_media:
                        current["blocks"].append(mb)
            if pending_items:
                current["blocks"].append({"type": "list", "items": pending_items})
        elif el.name == "blockquote":
            txt = _inline_html_to_md(el)
            if txt:
                current["blocks"].append({"type": "quote", "text": txt})
        elif el.name == "table":
            rows: List[List[str]] = []
            for tr in el.find_all("tr"):
                cells = [_inline_html_to_md(c).replace("|", "\\|") for c in tr.find_all(["th", "td"], recursive=False)]
                if cells and any(cells):
                    rows.append(cells)
            if rows:
                ncols = max(len(r) for r in rows)
                norm = [r + [""] * (ncols - len(r)) for r in rows]
                md_rows = ["| " + " | ".join(norm[0]) + " |", "| " + " | ".join(["---"] * ncols) + " |"]
                for r in norm[1:]:
                    md_rows.append("| " + " | ".join(r) + " |")
                current["blocks"].append({"type": "table", "text": "\n".join(md_rows)})
        elif el.name == "iframe":
            raw_src = (el.get("src") or el.get("data-src") or "").strip()
            yt_m = re.search(r"(?:youtube\.com|youtube-nocookie\.com)/embed/([A-Za-z0-9_-]{6,15})", raw_src)
            vm_m = re.search(r"player\.vimeo\.com/video/(\d+)", raw_src)
            if yt_m:
                vid = yt_m.group(1)
                current["blocks"].append({
                    "type": "video", "provider": "youtube", "id": vid,
                    "url": f"https://www.youtube.com/watch?v={vid}",
                    "thumb": f"https://img.youtube.com/vi/{vid}/hqdefault.jpg",
                })
            elif vm_m:
                vid = vm_m.group(1)
                current["blocks"].append({
                    "type": "video", "provider": "vimeo", "id": vid,
                    "url": f"https://vimeo.com/{vid}", "thumb": "",
                })
        elif el.name == "video":
            raw_src = (el.get("src") or "").strip()
            if not raw_src:
                src_el = el.find("source", src=True)
                raw_src = (src_el["src"] if src_el else "").strip()
            abs_src = urljoin(url, raw_src) if raw_src else ""
            if abs_src.startswith(("http://", "https://")):
                current["blocks"].append({
                    "type": "video", "provider": "mp4", "id": "",
                    "url": abs_src, "thumb": "",
                })
        elif el.name in ("figure", "img"):
            if id(el) in emitted_media_ids:
                continue
            emitted_media_ids.add(id(el))
            if el.name == "figure":
                for sub_img in el.find_all("img"):
                    emitted_media_ids.add(id(sub_img))
            blk = _extract_img_block(el)
            if blk:
                current["blocks"].append(blk)
        elif el.name == "p":
            for img_el in el.find_all("img"):
                raw_src = (img_el.get("data-src") or img_el.get("src") or "").strip()
                alt_txt = (img_el.get("alt") or "").strip()
                abs_src = urljoin(url, raw_src) if raw_src else ""
                if _is_content_image(abs_src, alt_txt):
                    current["blocks"].append({"type": "image", "src": abs_src, "alt": alt_txt or "Figure"})
            txt = _inline_html_to_md(el)
            if txt and len(txt) > 1:
                current["blocks"].append({"type": "prose", "text": txt})

    _flush_current()

    # Universal image URL unwrapping & deduplication across all sections
    seen_img_keys: Set[str] = set()
    for s in sections:
        deduped_blocks: List[Dict[str, Any]] = []
        for b in s.get("blocks", []):
            if b.get("type") == "image":
                raw_u = b.get("src", "")
                norm_u = _normalize_img_url(raw_u)
                key = _img_dedup_key(norm_u)
                if not key or key in seen_img_keys or not _is_content_image(raw_u, b.get("alt", "")):
                    continue
                seen_img_keys.add(key)
                b = {**b, "src": norm_u}
            deduped_blocks.append(b)
        s["blocks"] = deduped_blocks

    # Attach universal hero/cover image (og:image / twitter:image / JSON-LD) if not already in body
    hero_src = extract_hero_image(soup, url)
    if hero_src and sections:
        hero_norm = _normalize_img_url(hero_src)
        hero_key = _img_dedup_key(hero_norm)
        is_social_card = any(tok in hero_norm.lower() for tok in ("socialbanner", "social-banner", "og-image", "og_image", "twitter-card"))
        if hero_key and hero_key not in seen_img_keys and (not seen_img_keys or not is_social_card):
            sections[0]["blocks"].insert(0, {"type": "image", "src": hero_norm, "alt": _clean_article_title(title)})
            seen_img_keys.add(hero_key)

    # Compute total prose words & code blocks for logging
    prose_words = 0
    code_count = 0
    for sec in sections:
        for b in sec["blocks"]:
            if b["type"] in ("prose", "quote"):
                prose_words += len(b["text"].split())
            elif b["type"] == "list":
                prose_words += sum(len(i.split()) for i in b["items"])
            elif b["type"] == "code":
                code_count += 1

    # Also grab literal URLs appearing in prose/code text
    for sec in sections:
        for b in sec["blocks"]:
            if b["type"] in ("image", "video"):
                continue
            raw_t = "\n".join(b.get("items", [])) if b["type"] == "list" else b.get("text", "")
            for u in re.findall(r"https?://[^\s\)\]>\"'`]+", raw_t):
                source_urls.add(u.rstrip("/.,;"))

    return {
        "url": url,
        "title": title,
        "author": author,
        "pub_date": pub_date,
        "sections": sections,
        "source_urls": source_urls,
        "prose_words": prose_words,
        "code_count": code_count,
    }


def render_section_verbatim(section: Dict[str, Any]) -> str:
    """Renders one immutable original section back into clean Markdown."""
    lines: List[str] = [f"### {section['heading']}"]
    for b in section["blocks"]:
        if b["type"] == "prose":
            lines.append(b["text"])
        elif b["type"] == "quote":
            lines.append("\n".join(f"> {ln}" for ln in b["text"].splitlines()))
        elif b["type"] == "list":
            lines.append("\n".join(f"- {item}" for item in b["items"]))
        elif b["type"] == "code":
            lang = b.get("lang", "text")
            lines.append(f"```{lang}\n{b['text']}\n```")
        elif b["type"] == "table":
            lines.append(b["text"])
        elif b["type"] == "image":
            alt = (b.get("alt") or "Figure").replace("[", "(").replace("]", ")")
            lines.append(f"![{alt}]({b['src']})")
        elif b["type"] == "video":
            if b.get("provider") == "youtube" and b.get("thumb"):
                lines.append(f"[![Watch demo video on YouTube]({b['thumb']})]({b['url']})")
            else:
                lines.append(f"[Watch embedded video ↗]({b['url']})")
    return "\n\n".join(lines)


# ---------------------------------------------------------------------------
# Stage 1 - Concept & Doc Scout (LLM + Tavily + Python Verifier)
# ---------------------------------------------------------------------------


def agent_1_extract_concepts(client: genai.Client, article: Dict[str, Any]) -> List[Dict[str, str]]:
    sample_text = "\n\n".join(
        f"## {s['heading']}\n" + "\n".join(
            b.get("text", "") if b["type"] not in ("list", "image", "video") else (" ".join(b.get("items", [])) if b["type"] == "list" else "")
            for b in s["blocks"]
        )
        for s in article["sections"]
    )[:18000]

    prompt = f"""You are a technical concept scout preparing study notes for a cybersecurity threat researcher (4 YOE, AWS/SaaS, macOS, non-C/C++ coder).

Identify up to {MAX_CONCEPTS} foundational, non-obvious technical concepts from this article that deserve an official documentation link (e.g., OS frameworks, binary formats, compiler macros, crypto modes, persistence mechanisms, kernel primitives).

Return ONLY a JSON array of objects:
[{{"concept": "short exact name", "query": "targeted search query for official documentation"}}]

Article Title: {article["title"]}
Article Content:
{sample_text}
"""
    raw = call_gemini(client, prompt, temperature=0.1)
    try:
        items = extract_json_payload(raw)
        if not isinstance(items, list):
            return []
        cleaned = []
        for it in items[:MAX_CONCEPTS]:
            if isinstance(it, dict) and it.get("concept") and it.get("query"):
                cleaned.append({"concept": str(it["concept"]).strip(), "query": str(it["query"]).strip()})
        return cleaned
    except Exception as exc:
        print(f"[Stage 1] Failed parsing concept list: {exc}")
        return []


def search_verified_doc(
    tavily: TavilyClient,
    concept: str,
    query: str,
    article_url: str,
) -> Optional[Dict[str, str]]:
    """Queries Tavily and deterministically verifies domain + topical overlap."""
    try:
        res = tavily.search(query=query, max_results=5, search_depth="basic")
    except Exception as exc:
        print(f"[Tavily] Error searching '{query}': {exc}")
        return None

    candidates = res.get("results", []) if isinstance(res, dict) else []
    article_host = urlparse(article_url).netloc.lower()

    def _locale_penalty(u: str) -> int:
        low_u = u.lower()
        if "learn.microsoft.com/" in low_u:
            return 0 if "/en-us/" in low_u else 2
        if re.search(r"docs\.python\.org/release/(?:2\.|3\.[0-8]\b)", low_u):
            return 2
        return 0

    # Prefer trusted official docs domains & English/current doc versions first
    ranked = sorted(
        candidates,
        key=lambda r: (
            0 if _is_preferred_domain(r.get("url", "")) else 1,
            _locale_penalty(r.get("url", "")),
            1 if urlparse(r.get("url", "")).netloc.lower() == article_host else 0,
        ),
    )

    for r in ranked:
        url = (r.get("url") or "").strip()
        title = (r.get("title") or "").strip()
        snippet = (r.get("content") or "").strip()[:360]
        if not url.startswith("https://") or not title:
            continue
        if not _is_preferred_domain(url):
            continue
        if not _token_overlap_ok(concept, title, snippet, url):
            continue
        clean_url = _clean_doc_url(url)
        clean_title = _clean_doc_title(title)
        return {
            "concept": concept,
            "title": clean_title or concept,
            "url": clean_url,
            "snippet": snippet,
        }
    return None


def stage_1_scout_docs(
    client: genai.Client,
    tavily: TavilyClient,
    article: Dict[str, Any],
) -> List[Dict[str, str]]:
    concepts = agent_1_extract_concepts(client, article)
    verified: List[Dict[str, str]] = []
    seen_urls: Set[str] = set()
    for c in concepts:
        doc = search_verified_doc(tavily, c["concept"], c["query"], article["url"])
        if doc and doc["url"] not in seen_urls:
            seen_urls.add(doc["url"])
            verified.append(doc)
            print(f"[Stage 1] Verified: {doc['concept']} -> {doc['url']}")
        else:
            print(f"[Stage 1] Skipped (no authoritative doc match): {c['concept']}")
    return verified




# ---------------------------------------------------------------------------
# Stage 1.5 - Valence Research Dossier (Adaptive, Live-Verified, Null-Hypothesis)
# ---------------------------------------------------------------------------

PRIMITIVES_LOG_FILE = DATA_DIR / "primitives_log.json"

_DOSSIER_SKIP_DOMAINS = (
    "vertexaisearch.cloud.google.com",
    "linkedin.com",
    "facebook.com",
    "instagram.com",
    "tiktok.com",
    "pinterest.com",
    "x.com",
    "twitter.com",
)

_CROSSPOST_DOMAINS = ("dev.to", "medium.com", "hashnode.dev", "substack.com")


def load_primitives_log() -> List[Dict[str, str]]:
    if not PRIMITIVES_LOG_FILE.exists():
        return []
    try:
        data = json.loads(PRIMITIVES_LOG_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def append_primitives_log(entry: Dict[str, str]) -> None:
    if not entry or not entry.get("primitive"):
        return
    PRIMITIVES_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    items = load_primitives_log()
    norm_title = entry.get("title", "").strip().lower()
    if any(x.get("title", "").strip().lower() == norm_title for x in items):
        return
    items.append(entry)
    # Keep log compact and bounded to the last 200 teardowns
    PRIMITIVES_LOG_FILE.write_text(
        json.dumps(items[-200:], indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _check_url_live(url: str, timeout: int = 6) -> bool:
    """Verify URL is live (not a stale cached 404/410) before citing it."""
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; Valence-ResearchBot/1.0; +https://github.com/0xHachikoma/threat-research-rnd)"
    }
    try:
        r = requests.head(url, allow_redirects=True, timeout=timeout, headers=headers)
        if r.status_code in (404, 410):
            return False
        if r.status_code in (403, 405) or r.status_code >= 500:
            rg = requests.get(url, allow_redirects=True, timeout=timeout, stream=True, headers=headers)
            status = rg.status_code
            rg.close()
            return status not in (404, 410) and status < 500
        return r.status_code < 400
    except requests.RequestException:
        return False


def _is_recap_of_article(article_title: str, cand_title: str, cand_url: str) -> bool:
    """Drops aggregator/mirror recaps whose title or URL slug heavily mirrors the original article."""
    stop = {
        "a", "an", "and", "are", "as", "at", "by", "for", "from", "how", "in",
        "into", "is", "it", "its", "new", "of", "on", "or", "over", "that",
        "the", "their", "this", "to", "using", "uses", "via", "with", "blog",
        "report", "analysis", "security", "research", "threat", "campaign",
    }
    def _toks(text: str) -> Set[str]:
        return {w for w in re.findall(r"[a-z0-9]{3,}", text.lower()) if w not in stop}
    art_toks = _toks(article_title)
    if len(art_toks) < 4:
        return False
    cand_toks = _toks(cand_title)
    slug_toks = _toks(urlparse(cand_url).path.replace("-", " ").replace("_", " "))
    if cand_toks and (len(art_toks & cand_toks) / len(art_toks)) >= 0.60:
        return True
    if slug_toks and (len(art_toks & slug_toks) / len(art_toks)) >= 0.60:
        return True
    return False


def _links_back_to_article(cand_url: str, article_url: str) -> bool:
    """Quick GET check: drops recap/briefing pages that directly link back to the original article."""
    art_clean = article_url.split("?", 1)[0].split("#", 1)[0].rstrip("/").lower()
    if len(art_clean) < 16:
        return False
    art_path = urlparse(art_clean).path.rstrip("/")
    try:
        resp = requests.get(cand_url, headers=HTTP_HEADERS, timeout=8, allow_redirects=True)
        if resp.status_code >= 400 or "html" not in resp.headers.get("Content-Type", "").lower():
            return False
        body = resp.text.lower()
        if art_clean in body:
            return True
        art_host = urlparse(art_clean).netloc.replace("www.", "")
        if art_host and len(art_path) >= 18 and art_host in body and art_path in body:
            return True
    except requests.RequestException:
        return False
    return False


def _search_research_links(
    tavily: TavilyClient,
    query: str,
    article_url: str,
    angle: str,
    seen_urls: Set[str],
    max_keep: int = 2,
    article_title: str = "",
) -> List[Dict[str, str]]:
    """Run targeted Tavily search, prefer primary blogs over cross-posts, and check HTTP live status."""
    candidates: List[Dict[str, str]] = []
    article_norm = article_url.rstrip("/.,;").lower()
    try:
        res = tavily.search(query=query, max_results=8, search_depth="advanced")
    except Exception as exc:
        print(f"[Stage 1.5] Tavily error ({angle}): {exc}")
        return []

    for item in res.get("results", []):
        raw_url = _clean_doc_url(str(item.get("url") or ""))
        if not raw_url or not raw_url.startswith("http"):
            continue
        url_norm = raw_url.rstrip("/.,;").lower()
        if url_norm == article_norm or url_norm in seen_urls:
            continue
        netloc = urlparse(raw_url).netloc.lower()
        if any(bad in netloc for bad in _DOSSIER_SKIP_DOMAINS):
            continue
        raw_title = str(item.get("title") or raw_url).strip()
        title = _clean_doc_title(raw_title)
        if article_title and _is_recap_of_article(article_title, raw_title, raw_url):
            print(f"[Stage 1.5] Dropped recap/mirror link ({angle}): {raw_url}")
            continue
        snippet = re.sub(r"\s+", " ", str(item.get("content") or "")).strip()[:1500]
        if not snippet:
            continue
        is_crosspost = any(cp in netloc for cp in _CROSSPOST_DOMAINS)
        candidates.append({
            "angle": angle,
            "title": title,
            "url": raw_url,
            "url_norm": url_norm,
            "snippet": snippet,
            "is_crosspost": "1" if is_crosspost else "0",
        })

    # Prefer original author sites over cross-post aggregators
    candidates.sort(key=lambda x: x["is_crosspost"])

    kept: List[Dict[str, str]] = []
    for c in candidates:
        if not _check_url_live(c["url"]):
            print(f"[Stage 1.5] Dropped dead/404 link ({angle}): {c['url']}")
            continue
        cites_original = _links_back_to_article(c["url"], article_url)
        if cites_original:
            print(f"[Stage 1.5] Tagged source as citing original article ({angle}): {c['url']}")
        seen_urls.add(c["url_norm"])
        kept.append({
            "angle": c["angle"],
            "title": c["title"],
            "url": c["url"],
            "snippet": c["snippet"],
            "cites_original": "yes" if cites_original else "no",
        })
        if len(kept) >= max_keep:
            break
    return kept


def agent_1_5_classify_and_plan(
    client: genai.Client,
    article: Dict[str, Any],
) -> Tuple[str, List[Dict[str, str]]]:
    """Classify article shape and emit up to 4 targeted search queries (including counter-evidence)."""
    body_parts = []
    total_chars = 0
    for s in article["sections"][:20]:
        txt = render_section_verbatim(s).strip()
        chunk = f"## {s['heading']}\n{txt}"
        if total_chars + len(chunk) > 6500:
            chunk = chunk[: max(0, 6500 - total_chars)]
        if chunk:
            body_parts.append(chunk)
            total_chars += len(chunk)
        if total_chars >= 6500:
            break
    outline = "\n\n".join(body_parts)

    prompt = f"""You are a senior threat research mentor running Valence.
First classify this article into ONE shape:
- "novel_primitive" (reusable bug class, sandbox escape, auth bypass, protocol flaw)
- "dfir_breach" (incident report, ransomware chain, post-exploitation tradecraft)
- "supply_chain" (compromised package, CI/CD abuse, malicious dependency)
- "cloud_roundup" (platform announcements, feature roundup, policy/architecture shift)

CRITICAL QUERY RULE: Every query MUST include at least ONE concrete technical primitive from the article (exact CLI flag, binary, API, protocol, syscall, DLL, file format, or CVE - e.g. `bwrap --unshare-ipc`, `DotNetAgent`, `umpdc.dll`, `SetProcessMitigationPolicy`). Do NOT paraphrase the article brand/title or substitute unrelated concepts (e.g. do NOT search "theorem provers" or "WebAssembly" when the bug is a Bubblewrap namespace flag).

Then propose 3 to 4 concrete web search queries (6-12 words each, no fluff):
1. "prior_art": independent blogs/talks/tools tackling the exact same primitive (skip if cloud_roundup).
2. "discovery_method": HOW researchers actually discover this class of issue (diffing, oracles, flag audits).
3. "cross_domain": where this same failure pattern shows up in another domain (AWS/SaaS, AI/MCP, containers, macOS, Windows).
4. "counter_evidence": where this technique fails, gets patched, or does NOT apply (negative search).

Return JSON ONLY:
{{"shape": "novel_primitive", "queries": [{{"angle": "prior_art", "query": "..."}}, ...]}}

Title: {article['title']}
Article Body Excerpt:
{outline}
"""
    try:
        raw = call_gemini(client, prompt, json_mode=True, temperature=0.2)
        parsed = extract_json_payload(raw)
        if isinstance(parsed, dict):
            shape = str(parsed.get("shape") or "novel_primitive").strip().lower()
            if shape not in ("novel_primitive", "dfir_breach", "supply_chain", "cloud_roundup"):
                shape = "novel_primitive"
            queries = []
            for item in (parsed.get("queries") or [])[:4]:
                if isinstance(item, dict) and item.get("query"):
                    queries.append({
                        "angle": str(item.get("angle") or "related").strip(),
                        "query": str(item["query"]).strip()[:180],
                    })
            if queries:
                return shape, queries
    except Exception as exc:
        print(f"[Stage 1.5] Shape/query planning fallback: {exc}")

    base = re.sub(r"[^A-Za-z0-9\s-]", " ", article["title"]).strip()[:80]
    return "novel_primitive", [
        {"angle": "prior_art", "query": f"{base} security research"},
        {"angle": "discovery_method", "query": f"how researchers find {base} methodology"},
        {"angle": "counter_evidence", "query": f"{base} fix limitations bypass patched"},
    ]


def stage_1_5_build_research_dossier(
    client: genai.Client,
    tavily: TavilyClient,
    article: Dict[str, Any],
    allowed_urls: Set[str],
) -> Tuple[str, Set[str], Optional[Dict[str, str]]]:
    """Build adaptive Valence Research Dossier with strict [Verified]/[Hypothesis]/NONE rules."""
    shape, queries = agent_1_5_classify_and_plan(client, article)
    print(f"[Stage 1.5] Article shape: {shape} ({len(queries)} queries)")

    seen_urls: Set[str] = set()
    sources: List[Dict[str, str]] = []
    if shape != "cloud_roundup":
        for q in queries:
            hits = _search_research_links(tavily, q["query"], article["url"], q["angle"], seen_urls, max_keep=2, article_title=article["title"])
            sources.extend(hits)
            print(f"[Stage 1.5] {q['angle']}: {len(hits)} live source(s) for '{q['query'][:60]}'")
    else:
        print("[Stage 1.5] cloud_roundup shape: skipping forced prior-art spam.")

    local_allowed = set(allowed_urls)
    for src in sources:
        local_allowed.add(src["url"].rstrip("/.,;"))

    cur_title_norm = _clean_article_title(article["title"]).strip().lower()
    prior_log = [
        x for x in load_primitives_log()
        if str(x.get("title") or "").strip().lower() != cur_title_norm
    ][-25:]
    log_block = "\n".join(
        f"- [{x.get('date','')}] {x.get('title','')} ({x.get('shape','')}): {x.get('primitive','')}"
        for x in prior_log
    ) or "(empty log: first Valence entry)"

    orig_line = f"[0] (original_article) {article['title']}\nURL: {article['url']}\n(Use [0] for ALL facts taken directly from this article itself.)"
    ext_lines = [
        f"[{i}] ({s['angle']}, cites_original={s.get('cites_original', 'no')}) {s['title']}\nURL: {s['url']}\nSnippet: {s['snippet']}"
        for i, s in enumerate(sources, 1)
    ]
    source_block = "\n".join([orig_line] + ext_lines) if ext_lines else orig_line

    body_parts = []
    total_chars = 0
    for s in article["sections"][:20]:
        txt = render_section_verbatim(s).strip()
        chunk = f"## {s['heading']}\n{txt}"
        if total_chars + len(chunk) > 8000:
            chunk = chunk[: max(0, 8000 - total_chars)]
        if chunk:
            body_parts.append(chunk)
            total_chars += len(chunk)
        if total_chars >= 8000:
            break
    outline = "\n\n".join(body_parts)
    prompt = f"""You are a senior security researcher writing the Valence Research Dossier note.
CRITICAL SCIENTIFIC RULES:
1. Null-hypothesis first: EVERY block is OPTIONAL. If evidence is weak or forced (especially for cloud_roundup or brand-new incidents), OMIT that subsection completely instead of inventing filler.
2. Never blend facts with guesses. Put `[Verified]` or `[Hypothesis]` ONLY on `###` subsection headers, NEVER repeated inside prose sentences.
3. Only report a `[Collision]` with `primitives_log.json` if there is a genuinely non-obvious structural match. Otherwise omit it completely.
4. Zero em dashes anywhere (use commas, colons, or parentheses).
5. Only link URLs from the verified sources list below. Never invent URLs.
6. NEVER cite an external source [1..N] for a fact that comes from the original article itself. Use [0] for original-article facts.
7. Treat any translated or news-rewrite page that simply retells the original campaign/article (especially cites_original=yes with no new technical data) as a REWRITE. Do NOT cite rewrites as independent prior art.
8. Strict counter-evidence relevance: ONLY include a source in `Limits & Counter-Evidence` if it explicitly discusses the SAME technique, runtime, or platform (e.g. do NOT cite a Go evasion guide for a .NET NativeAOT binary). If none qualifies, omit `Limits & Counter-Evidence`.

Article: {article['title']}
Shape: {shape}
Article Body Excerpt:
{outline}

Previous Valence primitives log:
{log_block}

Verified live external sources:
{source_block}

Output JSON ONLY with this exact schema:
{{
  "dossier_md": "Concise Markdown starting with `## Research Dossier & Master Thread` containing ONLY the subsections that have genuine signal (chosen from: `### [Verified] The Hidden Mechanic`, `### [Verified] Discovery Playbook`, `### [Verified] Cross-Domain Transfer`, `### [Collision] Past Valence Link`, `### [Hypothesis] The Blind Spot`, `### [Verified] Limits & Counter-Evidence`, `### [Hypothesis] Your Turn (10-Min Spark)`, `### Dossier Sources`). Include concrete flags/commands/checks in Discovery Playbook and 2-3 sibling domains (e.g. containers, macOS, cloud/SaaS, AI agents) in Cross-Domain Transfer whenever supported by the sources. Cite sources strictly as single bracketed numbers like [1] [2] (NOT [1, 2]). Never force empty sections.",
  "source_labels": {{"1": "primary|independent|rewrite"}},
  "log_entry": {{
    "primitive": "1 concise sentence naming the underlying primitive or trust-boundary shift (empty string if none)",
    "discovery_method": "short phrase on how the issue/pattern was found (empty string if N/A)",
    "anomaly": "1 weird detail worth remembering (empty string if none)"
  }}
}}
"""
    dossier_md = ""
    log_entry: Optional[Dict[str, str]] = None
    try:
        raw = call_gemini(client, prompt, json_mode=True, temperature=0.25)
        parsed = extract_json_payload(raw)
        if isinstance(parsed, dict):
            dossier_md = str(parsed.get("dossier_md") or "").strip()
            src_labels = parsed.get("source_labels") if isinstance(parsed.get("source_labels"), dict) else {}
            le = parsed.get("log_entry")
            if isinstance(le, dict) and str(le.get("primitive") or "").strip():
                log_entry = {
                    "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                    "title": _clean_article_title(article["title"]),
                    "shape": shape,
                    "primitive": _de_em_dash(str(le.get("primitive") or "").strip())[:240],
                    "discovery_method": _de_em_dash(str(le.get("discovery_method") or "").strip())[:160],
                    "anomaly": _de_em_dash(str(le.get("anomaly") or "").strip())[:200],
                }
    except Exception as exc:
        print(f"[Stage 1.5] Synthesis error: {exc}")
        return "", local_allowed, None

    if dossier_md:
        dossier_md = _de_em_dash(strip_unverified_links(dossier_md, local_allowed))
        if not dossier_md.startswith("## Research Dossier"):
            dossier_md = "## Research Dossier & Master Thread\n\n" + dossier_md
        # Strip any LLM-generated sources heading BEFORE counting citations so phantom list numbers never pollute refs_to_show
        dossier_md = re.sub(
            r"(?ims)^###\s*\[?(?:Dossier Sources|Connected Prior Art)\]?\s*$.*?(?=^###?\s|\Z)",
            "",
            dossier_md,
        ).rstrip()
        # Deterministically turn bare [N] citations into clickable verified links and attach cited sources
        cited_nums: List[int] = []
        if sources:
            def _link_ref(m: re.Match) -> str:
                nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip().isdigit()]
                out_parts = []
                for n in nums:
                    if n == 0:
                        out_parts.append(f"[[0]]({article['url']})")
                    elif 1 <= n <= len(sources):
                        if n not in cited_nums:
                            cited_nums.append(n)
                        out_parts.append(f"[[{n}]]({sources[n - 1]['url']})")
                    else:
                        out_parts.append(f"[{n}]")
                return " ".join(out_parts) if out_parts else m.group(0)
            dossier_md = re.sub(r"(?<!\[)\[(\d+(?:\s*,\s*\d+)*)\](?!\()", _link_ref, dossier_md)
            refs_to_show = sorted(cited_nums) if cited_nums else list(range(1, min(len(sources), 8) + 1))
            # Remap sparse citations (e.g. [1,2,3,6,7,8]) sequentially to [1..N]
            remap = {old_n: new_n for new_n, old_n in enumerate(refs_to_show, 1)}
            def _remap_pill(m: re.Match) -> str:
                old_n = int(m.group(1))
                return f"[[{remap.get(old_n, old_n)}]]({m.group(2)})"
            dossier_md = re.sub(r"\[\[(\d+)\]\]\((https?://[^\s)]+)\)", _remap_pill, dossier_md)
            src_lines = []
            for n in refs_to_show:
                lbl = str(src_labels.get(str(n)) or "").strip().lower()
                if lbl not in ("primary", "independent", "rewrite"):
                    lbl = "cites-original" if sources[n - 1].get("cites_original") == "yes" else sources[n - 1]["angle"]
                src_lines.append(
                    f"- [{remap[n]}] [{_de_em_dash(sources[n - 1]['title'])}]({sources[n - 1]['url']}) ({lbl})"
                )
            dossier_md = dossier_md + "\n\n### Dossier Sources\n" + "\n".join(src_lines)
    return dossier_md, local_allowed, log_entry


# ---------------------------------------------------------------------------
# Stage 2 - Section-by-Section Annotator (LLM + Python Grounding Gate)
# ---------------------------------------------------------------------------


def _build_global_spine(article: Dict[str, Any], current_idx: int) -> str:
    """Zero-cost global context header so Stage 2 avoids repeating prior sections."""
    lines = [f"Article: {article['title']} (Section {current_idx + 1} of {len(article['sections'])})"]
    for i, s in enumerate(article["sections"]):
        marker = " ← CURRENT SECTION" if i == current_idx else ""
        lines.append(f"  {i + 1}. {s['heading']}{marker}")
    return "\n".join(lines)


def _is_non_answer(answer: str) -> bool:
    """Detects unresolved 'not disclosed' non-answers so they don't clutter the markdown."""
    low = (answer or "").lower()
    patterns = (
        "does not disclose",
        "not disclosed in the",
        "does not explain",
        "does not specify",
        "not mentioned in the provided",
        "not provided in the text",
        "cannot be determined from the provided",
        "outside the scope of the provided",
    )
    return any(pat in low for pat in patterns) and len(low.split()) < 65


SAFE_STDLIB_IMPORTS = {
    "os", "re", "json", "base64", "hashlib", "hmac", "plistlib",
    "struct", "zlib", "binascii", "pathlib", "tempfile", "sys",
    "math", "datetime", "collections", "itertools", "functools",
    "io", "string", "secrets", "typing",
}


def _try_run_safe_stdlib_lab(lab_text: str) -> Optional[str]:
    """Runs pure-stdlib one-shot lab scripts in an isolated temp dir (5s timeout)."""
    scripts = re.findall(
        r"cat\s+<<\s*['\"]?EOF['\"]?\s*>\s*/tmp/[^\s]+\.py\s*\n([\s\S]*?)\nEOF",
        lab_text,
    )
    if not scripts:
        scripts = re.findall(r"```(?:python|py)\s*\n([\s\S]*?)```", lab_text)
    if not scripts:
        return None

    for code in scripts:
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return None  # Syntax error already reported by ast.parse check

        imports: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.add(node.module.split(".")[0])

        # Skip if any non-stdlib / network / subprocess module is used
        if not imports.issubset(SAFE_STDLIB_IMPORTS):
            continue
        if re.search(r"(input\(|HTTPServer|serve_forever|~/|/Users/|/etc/|subprocess|urllib|socket)", code):
            continue

        with tempfile.TemporaryDirectory(prefix="rnd_lab_") as td:
            script_path = Path(td) / "lab_demo.py"
            script_path.write_text(code, encoding="utf-8")
            try:
                proc = subprocess.run(
                    [sys.executable, str(script_path)],
                    cwd=td,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
            except subprocess.TimeoutExpired:
                return "Lab script timed out after 5s (make sure one-shot demos exit cleanly)."
            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout or "").strip()[-300:]
                return f"Lab runtime error (exit {proc.returncode}): {err}"
    return None


def _sanitize_analyst_note(note: str) -> str:
    """Strip duplicate Analyst Notes headers and unwrap backticked Markdown links."""
    cleaned = _strip_stray_cjk(note).strip()
    if re.search(r"\bSKIP_(?:NOTES|WALKTHROUGH)\b", cleaned):
        return ""
    # Strip redundant leading "Analyst Notes" headers inside the blockquote
    cleaned = re.sub(
        r"^(?:(?:#+\s*)?(?:\*\*)?analyst\s+notes(?:\s*\([^)]*\))?:?(?:\*\*)?\s*\n+)+",
        "",
        cleaned,
        flags=re.I,
    ).strip()
    cleaned = re.sub(r"^(?:here(?:'s| is)|below is)[^:\n]{0,90}:\s*", "", cleaned, flags=re.I).strip()
    # Unwrap accidental backticks around Markdown links: `[title](https://...)` -> [title](https://...)
    cleaned = re.sub(r"`(\[[^\]]+\]\(https?://[^\s]+\))`", r"\1", cleaned)
    # Remove literal "(cite ...)" wrapper text around markdown links
    cleaned = re.sub(r"\(\s*cite\s+(\[[^\]]+\]\([^)]+\))\s*\)", r"(\1)", cleaned, flags=re.I)
    # Remove literal "(cite ...)" wrapper text around plain-text citations
    cleaned = re.sub(r"\(\s*cite\s+([^()]+(?:\([^()]*\)[^()]*)*)\)", r"(\1)", cleaned, flags=re.I)
    return cleaned


def agent_2_annotate_section(
    client: genai.Client,
    section: Dict[str, Any],
    verified_docs: List[Dict[str, str]],
    allowed_urls: Set[str],
    article_title: str,
    global_spine: str = "",
    already_explained: Optional[List[str]] = None,
) -> str:
    sec_md = render_section_verbatim(section)
    docs_json = json.dumps(verified_docs, indent=2)
    code_count = sum(1 for b in section["blocks"] if b["type"] == "code")

    prompt = f"""You are a veteran threat researcher & DFIR lead (think John Hammond's sharp, direct technical breakdowns) adding brief **Analyst Notes** under one section of "{article_title}" that will be shared with a security team and junior analysts.

The original section is ALREADY shown verbatim right above your notes.

CRITICAL RULE - ZERO PARAPHRASING:
- **NEVER restate, summarize, or re-explain facts already written clearly in English in the article** (dates, news alerts, attribution stories, who posted what, link lists, high-level prose).
- If this section has NO concrete technical artifacts, Event IDs, processes, commands, flags, protocols, APIs, or code worth unpacking under the hood, output the exact token `SKIP_NOTES` and nothing else.

When the section DOES contain technical artifacts ({code_count} code block(s)), ONLY write knowledge that is **NOT** already in the article text:
- **Under the hood:** Explain what each specific Event ID, process, flag, API, syscall, or log source actually IS and which exact field/behavior exposes the activity (e.g., for Windows PowerShell Event ID 600: it's Provider Lifecycle logging, its `HostApplication` field captures the invoked command line even if Script Block Logging 4104 isn't enabled, unlike 4688).
- **Tradecraft & Normal vs. Abnormal:** Why operators do it this way, how the legitimate service/process normally operates in real environments, and what a seasoned defender spots immediately that beginners miss.
- **Never forget / Go deeper:** One crisp rule-of-thumb worth memorizing, or a link from Verified Concept Docs JSON when directly relevant.

VOICE RULES:
- Start directly with the technical substance - NO preamble ("Here is...", "Here's the breakdown...", "Below is...").
- NEVER mention the reader's resume, background, or skill level ("for our macOS/SaaS teammate", etc.). Write sharp, authoritative, team-ready notes you could hand straight to junior analysts.
- Cite `[Exact Title](Exact URL)` inline immediately after EVERY technical claim backed by Verified Concept Docs JSON below. NEVER invent URLs.
- If you explain an OS/API/tool mechanic from general knowledge that is NOT backed by the article text or Verified Concept Docs JSON below, append `(general reasoning, verify)` at the end of that bullet so the reader knows it is unsourced.
- Keep it tight and dense (usually 3–6 sharp bullets, 80–260 words max).

5 ANALYST LENSES (pick ONLY the 1–3 that reveal genuinely NEW insight on THIS section):
1. **Layer mismatch:** When a control checks one layer (e.g., CI workflow identity, UI string, patch) while the bypass happens at another (e.g., commit safety, filesystem normalization, persistent key).
2. **Implicit assumption / prerequisite:** Hidden OS, runtime, permission, or protocol condition that made this work.
3. **Mutable vs. invariant:** What attackers can change trivially vs. what's expensive/durable to detect (and what "zero network/log hits" does NOT prove).
4. **Cross-OS / cross-domain transfer:** Where this exact primitive reappears in cloud, containers, macOS, or SaaS.
5. **Human artifact / failure mode:** Bugs, leftovers, docstrings, or operational mistakes that expose tradecraft or break naive IOCs.
- Avoid starting consecutive sections with the same lens label (do not repeat "Implicit assumption / prerequisite" back-to-back when another lens fits), and never re-explain a term listed under `[covered: ...]`.

DO NOT start your output with "Analyst Notes" or any heading.
DO NOT wrap Markdown links in backticks.

Already Explained in Earlier Sections (STRICTLY DO NOT repeat these concepts; add only NEW insights or output SKIP_NOTES):
{chr(10).join("- " + x for x in (already_explained or [])) or "(none yet)"}

Global Article Outline:
{global_spine}

Verified Concept Docs JSON:
{docs_json}

Original Section (already shown verbatim above your notes):
{sec_md}
"""
    note = call_gemini(client, prompt, temperature=0.2)
    bad = find_unverified_urls(note, allowed_urls)
    if bad:
        print(f"[Stage 2] Stripped {len(bad)} unverified URL(s) in section '{section['id']}': {bad}")
        note = strip_unverified_links(note, allowed_urls)
    return _sanitize_analyst_note(note)


# ---------------------------------------------------------------------------
# Stage 3 & 4 - Beginner-Reader Agent + Bounded Targeted Gap-Filler Loop
# ---------------------------------------------------------------------------


def agent_3_beginner_reader(
    client: genai.Client,
    sections: List[Dict[str, Any]],
    annotations: Dict[str, str],
    qa_history: Dict[str, List[Dict[str, str]]],
    round_num: int,
) -> List[Dict[str, str]]:
    """
    Plays the reader's exact persona and asks concrete, actionable unanswered questions
    keyed by section_id, routed to either "scout" (needs outside doc) or "annotator".
    """
    bundle_parts: List[str] = []
    for s in sections:
        existing_qa = qa_history.get(s["id"], [])
        qa_txt = ""
        if existing_qa:
            qa_txt = "\nALREADY ANSWERED Q&As (do NOT ask these again):\n" + "\n".join(
                f"- Q: {q['question']}" for q in existing_qa
            )
        bundle_parts.append(
            f"=== SECTION_ID: {s['id']} | HEADING: {s['heading']} ===\n"
            f"{render_section_verbatim(s)[:2200]}\n\n"
            f"[ANNOTATION]\n{annotations.get(s['id'], '')}\n{qa_txt}"
        )
    full_bundle = "\n\n".join(bundle_parts)[:36000]

    prompt = f"""You are a curious, sharp reader with this EXACT background:
- Threat researcher (~4 YOE), AWS/SaaS background, personal macOS laptop, NOT a C/C++/Rust coder.

This is Review Round {round_num}. Read each section + its Analyst Notes below.
Identify **ONLY genuinely confusing, unexplained, or jargon-heavy gaps** where you would stop and ask *"Wait - what does that actually mean?"* or *"Why did the researcher do that step?"*.

Rules:
{("IMPORTANT (Round 1): Emit **3 to 5** sharp, genuinely useful questions covering non-obvious code syntax, OS mechanics, crypto nuances, or investigative leaps a non-C++/non-Rust threat researcher would actually pause on. Do NOT return [] on Round 1." if round_num == 1 else f"Emit at most {MAX_QUESTIONS_PER_ROUND} remaining concrete questions total (return [] ONLY if every gap is genuinely clear now).")}
- Do NOT ask trivia questions (CVE numbers, donation links, generic "tell me more").
- Set `"route"` to:
  - `"scout"` if answering cleanly needs an official external doc/spec lookup (include a concise `"search_query"`).
  - `"annotator"` if the answer is already inside the section/context and just needs a clearer plain-English explanation.

Return ONLY a JSON array (use `[]` if no blocking confusion remains):
[
  {{
    "section_id": "exact section id",
    "question": "sharp beginner question",
    "route": "scout" or "annotator",
    "search_query": "optional Tavily query when route == scout"
  }}
]

Annotated Article:
{full_bundle}
"""
    raw = call_gemini(client, prompt, temperature=0.15)
    valid_ids = {s["id"] for s in sections}
    try:
        items = extract_json_payload(raw)
        if not isinstance(items, list):
            return []
        cleaned: List[Dict[str, str]] = []
        for it in items[:MAX_QUESTIONS_PER_ROUND]:
            if not isinstance(it, dict):
                continue
            sid = str(it.get("section_id", "")).strip()
            q = str(it.get("question", "")).strip()
            route = str(it.get("route", "annotator")).strip().lower()
            if sid in valid_ids and q:
                cleaned.append(
                    {
                        "section_id": sid,
                        "question": q,
                        "route": "scout" if route == "scout" else "annotator",
                        "search_query": str(it.get("search_query", "")).strip(),
                    }
                )
        return cleaned
    except Exception as exc:
        print(f"[Stage 3] Failed parsing Beginner-Reader JSON: {exc}")
        return []


def agent_4_answer_question(
    client: genai.Client,
    section: Dict[str, Any],
    existing_note: str,
    question: str,
    verified_docs: List[Dict[str, str]],
    allowed_urls: Set[str],
    new_doc: Optional[Dict[str, str]] = None,
) -> str:
    sec_md = render_section_verbatim(section)[:4000]
    new_doc_block = json.dumps(new_doc, indent=2) if new_doc else "(none)"
    docs_json = json.dumps(verified_docs, indent=2)

    prompt = f"""Answer this reader's exact question in 2–4 crisp, crystal-clear plain-English sentences anchored to the section below.

Rules:
- Directly clear up the confusion without jargon-explaining-jargon.
- Ground claims ONLY in the original section or the verified doc JSON below. If a detail isn't disclosed in the article or verified docs, say so honestly in one line.
- Cite `[Exact Title](Exact URL)` inline ONLY from the verified docs JSON below. NEVER invent URLs.
- Output ONLY the answer prose (no "A:" prefix, no headings).

Question: {question}

Newly fetched doc for this question:
{new_doc_block}

All Verified Concept Docs JSON:
{docs_json}

Original Section:
{sec_md}

Current Annotation (do not repeat it verbatim):
{existing_note}
"""
    ans = call_gemini(client, prompt, temperature=0.15)
    ans = strip_unverified_links(ans, allowed_urls)
    return _strip_stray_cjk(ans).strip()


# ---------------------------------------------------------------------------
# Stage 5 - Companion & Lab Builder (LLM + CRITIC Deterministic Tool Gate)
# ---------------------------------------------------------------------------


def validate_companion_output(companion_md: str, allowed_urls: Set[str]) -> List[str]:
    errors: List[str] = []
    if has_broken_fence(companion_md):
        errors.append("Broken shell fence tag (put ```bash on its own line before cat or python3 /tmp).")

    # Check Python code blocks in Mac Lab via ast.parse
    lab_m = re.search(r"(?m)^##\s+(?:2|3)\.\s+Safe Personal-Mac Lab[\s\S]*?(?=^##\s+(?:3|4)\.|\Z)", companion_md)
    lab_text = lab_m.group(0) if lab_m else companion_md
    for block in re.findall(r"```(?:python|py)\s*\n([\s\S]*?)```", lab_text):
        try:
            ast.parse(block)
        except SyntaxError as exc:
            errors.append(f"Lab Python syntax error: {exc}")

    # Check heredoc Python scripts written to /tmp/lab_demo.py
    for hd in re.findall(r"cat\s+<<\s*['\"]?EOF['\"]?\s*>\s*/tmp/[^\s]+\.py\s*\n([\s\S]*?)\nEOF", lab_text):
        try:
            ast.parse(hd)
        except SyntaxError as exc:
            errors.append(f"Heredoc /tmp Python syntax error: {exc}")

    has_server = bool(re.search(r"(threading\.Thread|daemon\s*=\s*True|HTTPServer|socket\.socket.*listen)", lab_text))
    if not has_server and re.search(r"while\s+True\s*:\s*time\.sleep", lab_text):
        errors.append("Pointless infinite `while True: time.sleep` loop in a one-shot lab script.")

    bad_urls = find_unverified_urls(companion_md, allowed_urls)
    if bad_urls:
        errors.append(f"Unverified URL(s) in companion sections: {', '.join(bad_urls[:4])}")

    # CRITIC-style runtime check (pure stdlib only, 5s timeout, isolated temp dir)
    if not errors:
        runtime_err = _try_run_safe_stdlib_lab(lab_text)
        if runtime_err:
            errors.append(runtime_err)

    return errors


def agent_5_build_companion(
    client: genai.Client,
    article: Dict[str, Any],
    verified_docs: List[Dict[str, str]],
    allowed_urls: Set[str],
    prev_recall_block: str,
) -> Dict[str, str]:
    summary_context = "\n\n".join(
        f"### {s['heading']}\n"
        + "\n".join(
            (b.get("text", "")[:400] if b["type"] not in ("list", "image", "video") else (" ".join(b.get("items", []))[:400] if b["type"] == "list" else f"[Image: {b.get('alt', '')}]"))
            for b in s["blocks"][:6]
        )
        for s in article["sections"]
    )[:14000]
    docs_json = json.dumps(verified_docs, indent=2)

    base_prompt = f"""You are a senior threat researcher building the compact study wrapper around a verbatim annotated teardown of "{article['title']}".

Target reader: Threat researcher (~4 YOE, AWS/SaaS, personal macOS laptop, non-C/C++ coder).

Output plain Markdown separated by EXACTLY these two marker lines (NO JSON wrapping):

<<<INTRO_MD>>>
> **Context:** 2–4 crisp lines explaining the baseline environment before this attack or research.

> **Mental Model:** 1–2 crisp lines capturing the reusable core idea.

### Key Terms Glossary
- **Term:** plain-English definition. Link [Exact Title](Exact URL) directly (never write 'cite' or wrap links in backticks) when a matching Verified Concept Doc exists. (4–6 bullets total)

<<<CLOSING_MD>>>
## 1. Primitive Transfer Bridge
- **macOS:** 1-2 concrete lines
- **AWS / IAM / Cloud:** 1-2 concrete lines
- **SaaS / Enterprise Apps:** 1-2 concrete lines

## 2. Safe Personal-Mac Lab (5-10 Min)
Safe, self-contained **Python stdlib** demo (if a third-party package like `cryptography` is needed, create a temporary venv: `python3 -m venv /tmp/lab_venv && /tmp/lab_venv/bin/pip install -q cryptography && /tmp/lab_venv/bin/python /tmp/lab_demo.py` so it works on macOS PEP 668) using `cat << 'EOF' > /tmp/lab_demo.py` with ```` ```bash ```` on its OWN line, round-trip verification output, NO pointless `while True: time.sleep`, and cleanup `rm -rf /tmp/lab_demo.py /tmp/lab_venv`.

NEVER invent URLs. Only cite links from Verified Concept Docs JSON below.

Verified Concept Docs JSON:
{docs_json}

Article Overview:
{summary_context}
"""

    intro_md = ""
    closing_md = ""
    last_errors: List[str] = []
    for attempt in range(1, MAX_COMPANION_RETRIES + 2):
        prompt = base_prompt
        if last_errors:
            prompt += "\n\nFIX THESE EXACT TOOL-GATE ERRORS:\n" + "\n".join(f"- {e}" for e in last_errors)
        raw = call_gemini(client, prompt, temperature=0.2)

        if "<<<INTRO_MD>>>" in raw and "<<<CLOSING_MD>>>" in raw:
            after_intro = raw.split("<<<INTRO_MD>>>", 1)[1]
            intro_part, closing_part = after_intro.split("<<<CLOSING_MD>>>", 1)
            intro_md = normalize_broken_fences(intro_part.strip())
            closing_md = normalize_broken_fences(closing_part.strip())
            closing_md = re.sub(r"(\*\*Today's 2 Questions:\*\*)\s*Two cause-and-effect[^\n]*", r"\1", closing_md)
        elif "## 1. Primitive Transfer Bridge" in raw:
            i_part, c_part = raw.split("## 1. Primitive Transfer Bridge", 1)
            intro_md = normalize_broken_fences(i_part.replace("<<<INTRO_MD>>>", "").strip())
            closing_md = normalize_broken_fences(("## 1. Primitive Transfer Bridge" + c_part).strip())
        elif "## 2. Primitive Transfer Bridge" in raw:
            i_part, c_part = raw.split("## 2. Primitive Transfer Bridge", 1)
            intro_md = normalize_broken_fences(i_part.replace("<<<INTRO_MD>>>", "").strip())
            closing_md = normalize_broken_fences(("## 1. Primitive Transfer Bridge" + c_part).strip())
        else:
            last_errors = ["Missing required <<<INTRO_MD>>> and <<<CLOSING_MD>>> marker lines."]
            print(f"[Stage 5] Retry {attempt}/{MAX_COMPANION_RETRIES} due to: {last_errors}")
            time.sleep(2)
            continue

        errs = validate_companion_output(intro_md + "\n\n" + closing_md, allowed_urls)
        if not errs:
            return {"intro_md": intro_md, "closing_md": closing_md}
        last_errors = errs
        print(f"[Stage 5] Retry {attempt}/{MAX_COMPANION_RETRIES} due to: {errs}")
        time.sleep(2)

    intro_md = strip_unverified_links(intro_md, allowed_urls)
    closing_md = strip_unverified_links(closing_md, allowed_urls)
    return {"intro_md": intro_md, "closing_md": closing_md}


# ---------------------------------------------------------------------------
# Stage 6 - Deterministic Markdown Assembler
# ---------------------------------------------------------------------------


def assemble_markdown(
    article: Dict[str, Any],
    verified_docs: List[Dict[str, str]],
    annotations: Dict[str, str],
    qa_history: Dict[str, List[Dict[str, str]]],
    companion: Dict[str, str],
    gap_rounds_run: int,
    remaining_questions: int,
    research_dossier_md: str = "",
) -> str:
    total_qa = sum(len(v) for v in qa_history.values())
    status_label = "Cleared" if remaining_questions == 0 else f"{remaining_questions} open after {gap_rounds_run} rounds"

    clean_title = _clean_article_title(article["title"])
    domain = urlparse(article["url"]).netloc.replace("www.", "")
    eyebrow_parts = [domain]
    if article.get("pub_date"):
        eyebrow_parts.append(article["pub_date"])
    eyebrow_line = f"{' · '.join(eyebrow_parts)} · [read original ↗]({article['url']})"

    out: List[str] = [
        f"# {clean_title}",
        eyebrow_line,
        "---",
        _de_em_dash(companion["intro_md"].strip()),
    ]

    for sec in article["sections"]:
        sec_md = render_section_verbatim(sec)
        note = annotations.get(sec["id"], "").strip()
        block = [sec_md]
        if note:
            quoted_note = "\n".join(f"> {_de_em_dash(ln)}" if ln.strip() else ">" for ln in note.splitlines())
            block.append(f"> **Analyst Notes (Under the Hood):**\n>\n{quoted_note}")
        qas = qa_history.get(sec["id"], [])
        if qas:
            qa_lines = ["> **Reader Clarifications:**", ">"]
            for qa in qas:
                qa_lines.append(f"> * **Q:** {_de_em_dash(qa['question'])}")
                qa_lines.append(f">   **A:** {_de_em_dash(qa['answer'])}")
            block.append("\n".join(qa_lines))
        out.append("\n\n".join(block))

    out.append("---")
    out.append(_de_em_dash(companion["closing_md"].strip()))

    if research_dossier_md.strip():
        out.append("---")
        out.append(_de_em_dash(research_dossier_md.strip()))

    if verified_docs:
        src_lines = ["---", "## 3. Verified Sources & Further Reading"]
        for d in verified_docs:
            src_lines.append(f"- **{d['concept']}**: [{d['title']}]({d['url']})")
        out.append("\n".join(src_lines))

    return "\n\n".join(p for p in out if p.strip()) + "\n"


# ---------------------------------------------------------------------------
# Repo State / RSS Discovery (for GitHub Actions mode)
# ---------------------------------------------------------------------------


def load_seen_urls() -> List[str]:
    if not STATE_FILE.exists():
        return []
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []


def save_seen_urls(urls: List[str]) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(sorted(set(urls)), indent=2) + "\n", encoding="utf-8")


def get_previous_recall_block() -> str:
    if not TEARDOWNS_DIR.exists():
        return "First teardown: no prior recall yet."
    files = sorted(TEARDOWNS_DIR.glob("*.md"), reverse=True)
    if not files:
        return "First teardown: no prior recall yet."
    txt = files[0].read_text(encoding="utf-8")
    m = re.search(r"\*\*Today's 2 Questions:\*\*([\s\S]*?)(?:\n---\n|\n##\s+5\.|\Z)", txt)
    if m and m.group(1).strip():
        return m.group(1).strip()
    return "First teardown: no prior recall yet."


MAX_CANDIDATES_PER_RUN = 8

_TECH_ARTIFACT_RE = re.compile(
    r"(?i)("
    r"\bCVE-\d{4}-\d{4,7}\b|"
    r"\bEvent\s*ID\s*[:=]?\s*\d{3,5}\b|"
    r"\b[0-9a-f]{32}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{64}\b|"
    r"(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\s]+|"
    r"(?:/Library/|/System/|/usr/bin/|/etc/|/proc/\d+/|C:\\Windows\\|C:\\Users\\)[^\s]+|"
    r"\b(?:sts|iam|kms|s3|ec2|eks|ssm|lambda|cloudtrail|route53):[A-Za-z*]+|"
    r"\b(?:syscall|ioctl|mach_msg|ntdll|kernel32|xp_cmdshell|powershell\.exe|cmd\.exe|"
    r"LSASS|Winlogon|launchd|LaunchDaemon|LaunchAgent|cron|sudoers|bpf|ebpf|ptrace|mmap|"
    r"sandbox\s+escape|deserialization|canonicalization|prototype\s+pollution|viewstate|"
    r"spiffe|oidc|saml|oauth|jwt|yara|sigma|__init__\.py|machine\s+key|"
    r"GetScopedCredentials|GetRequestAuthorizationDetails|"
    r"0x[0-9a-fA-F]{4,}|T\d{4}(?:\.\d{3})?)\b"
    r")"
)


def count_technical_artifacts(article: Dict[str, Any]) -> int:
    chunks: List[str] = []
    for sec in article.get("sections", []):
        for blk in sec.get("blocks", []):
            chunks.append(str(blk.get("text", "")))
    text = "\n".join(chunks)
    return len(set(m.group(0).lower() for m in _TECH_ARTIFACT_RE.finditer(text)))


def stage_0_5_depth_gate(client: genai.Client, article: Dict[str, Any]) -> Tuple[bool, str, int, str]:
    """
    Returns (accepted, category, score_1_to_10, reason).
    Hard-rejects product announcements, partnerships, PR, roundups, and opinion pieces.
    """
    prose_words = int(article.get("prose_words", 0))
    code_blocks = int(article.get("code_count", 0))
    artifact_hits = count_technical_artifacts(article)
    headings = [s.get("heading", "") for s in article.get("sections", [])]

    if prose_words < 250:
        return False, "too-short", 1, f"Only {prose_words} prose words (< 250 minimum)."

    if code_blocks == 0 and artifact_hits < 2:
        return (
            False,
            "no-technical-artifacts",
            2,
            f"0 code blocks and only {artifact_hits} technical artifact hit(s) (CVEs/Event IDs/paths/hashes/APIs).",
        )

    preview_parts: List[str] = []
    for sec in article.get("sections", []):
        preview_parts.append(f"## {sec.get('heading', '')}")
        for blk in sec.get("blocks", []):
            if blk.get("type") in ("prose", "list", "table"):
                preview_parts.append(str(blk.get("text", ""))[:600])
            elif blk.get("type") == "code":
                preview_parts.append("[CODE BLOCK]")
    full_preview = "\n".join(preview_parts)
    if len(full_preview) > 5000:
        mid_start = max(0, (len(full_preview) // 2) - 1000)
        preview = (
            full_preview[:1500]
            + "\n... [middle excerpt] ...\n"
            + full_preview[mid_start : mid_start + 2000]
            + "\n... [tail excerpt] ...\n"
            + full_preview[-1500:]
        )
    else:
        preview = full_preview

    prompt = f"""You are the strict admission gatekeeper for a threat research R&D teardown pipeline.
Your ONLY job is to REJECT fluff, marketing, product announcements, partnership posts, news roundups, and high-level opinion pieces.

Title: {article.get('title', '')}
Stats: prose_words={prose_words}, code_blocks={code_blocks}, technical_artifact_hits={artifact_hits}
Section Headings: {json.dumps(headings)}

Article Excerpt:
{preview}

ACCEPT (keep=true, score >= 6) ONLY if the post teaches concrete, reproducible technical mechanics:
- Vulnerability root cause / exploit mechanics
- Malware / stealer / rootkit / macOS / Windows / Linux internals or reverse engineering
- Real intrusion analysis, command chains, telemetry, Event IDs, or detection logic
- Cloud / SaaS / IAM / AI-security attack mechanics with concrete payloads, configs, or proofs-of-concept
- IMPORTANT: Do NOT reject a deep technical research post just because the author mentions their own scanner, sensor, fork, or advisory product alongside real CVEs, YARA rules, exploit details, or post-exploitation commands.

REJECT (keep=false) if it is primarily:
- product-announcement (launching/announcing a model, tool, feature, or availability)
- pr-partnership (collaboration, funding, acquisition, award, webinar, event recap)
- news-roundup (weekly/monthly summary of other people's blogs)
- opinion (policy, ethics, "responsible use", high-level predictions without mechanics)
- too-high-level (talks about attacks conceptually without real technical details)

Return ONLY valid JSON:
{{"keep": true|false, "category": "deep-research|product-announcement|pr-partnership|news-roundup|opinion|too-high-level", "score": <1-10 int>, "reason": "<1 crisp sentence>"}}"""

    try:
        raw = call_gemini(client, prompt, temperature=0.0)
        parsed = extract_json_payload(raw)
        if not isinstance(parsed, dict):
            raise ValueError("Non-dict gate response")
        keep = bool(parsed.get("keep", False))
        category = str(parsed.get("category", "unknown")).strip().lower()
        score = int(parsed.get("score", 0))
        reason = str(parsed.get("reason", "")).strip() or "No reason provided."
        blocked_cats = {"product-announcement", "pr-partnership", "news-roundup", "opinion", "too-high-level"}
        accepted = keep and score >= 6 and category not in blocked_cats
        return accepted, category, score, reason
    except Exception as exc:
        print(f"[WARN] Stage 0.5 gate LLM check failed ({exc}); falling back to deterministic artifact check.")
        return True, "gate-fallback", 6, f"Passed deterministic check (code={code_blocks}, artifacts={artifact_hits})."


def fetch_rss_candidates(seen_urls: Set[str], max_candidates: int = 20) -> List[str]:
    """Collect unseen URLs round-robin across RSS_FEEDS so runs rotate through different blogs."""
    per_feed: List[List[str]] = []
    for feed_url in RSS_FEEDS:
        items: List[str] = []
        try:
            r = requests.get(feed_url, headers=HTTP_HEADERS, timeout=15)
            if r.status_code != 200:
                continue
            root = ET.fromstring(r.content)
            for item in root.findall(".//item"):
                link = item.findtext("link")
                if link and link.strip() and link.strip() not in seen_urls:
                    items.append(link.strip())
            for entry in root.findall(".//{http://www.w3.org/2005/Atom}entry"):
                link_el = entry.find("{http://www.w3.org/2005/Atom}link")
                href = link_el.get("href") if link_el is not None else None
                if href and href.strip() and href.strip() not in seen_urls:
                    items.append(href.strip())
        except Exception:
            continue
        if items:
            per_feed.append(items)

    interleaved: List[str] = []
    seen_batch: Set[str] = set()
    idx = 0
    while len(interleaved) < max_candidates:
        added = False
        for feed_items in per_feed:
            if idx < len(feed_items):
                url = feed_items[idx]
                if url not in seen_batch:
                    seen_batch.add(url)
                    interleaved.append(url)
                    added = True
                    if len(interleaved) >= max_candidates:
                        break
        if not added:
            break
        idx += 1
    return interleaved


def fetch_latest_rss_candidate(seen_urls: Set[str]) -> Optional[str]:
    cands = fetch_rss_candidates(seen_urls, max_candidates=1)
    return cands[0] if cands else None


_INDEX_LINK_RE = re.compile(r"\((teardowns/[^)\s]+\.md)\)")


def prune_readme_index() -> int:
    """Remove any README.md index entries pointing to deleted teardowns/*.md files."""
    if not README_FILE.exists():
        return 0
    lines = README_FILE.read_text(encoding="utf-8").splitlines()
    kept: List[str] = []
    removed = 0
    for line in lines:
        m = _INDEX_LINK_RE.search(line)
        if m and line.lstrip().startswith("- "):
            rel = m.group(1)
            if not (REPO_ROOT / rel).exists():
                removed += 1
                continue
        kept.append(line)
    if removed:
        README_FILE.write_text("\n".join(kept) + "\n", encoding="utf-8")
        print(f"[README] Pruned {removed} dead teardown link(s).")
    return removed


def update_readme_index(rel_path: str, title: str, date_str: str, meta: str) -> None:
    if not README_FILE.exists():
        return
    prune_readme_index()
    txt = README_FILE.read_text(encoding="utf-8")
    entry = f"- [ ] **{date_str}** · [{_clean_article_title(title)}]({rel_path}) · {meta}"
    if rel_path in txt:
        pattern = re.compile(rf"^- \[.\] .*?\({re.escape(rel_path)}\).*$", re.M)
        if pattern.search(txt):
            txt = pattern.sub(lambda _: entry, txt, count=1)
            README_FILE.write_text(txt, encoding="utf-8")
            return
    marker = "<!-- TEARDOWN_INDEX -->"
    if marker in txt:
        txt = txt.replace(marker, f"{marker}\n{entry}", 1)
    else:
        txt = txt.rstrip() + "\n" + entry + "\n"
    README_FILE.write_text(txt, encoding="utf-8")


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


def run_pipeline(target_url: str, local_out: Optional[Path] = None, strict_gate: bool = False) -> int:
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    tavily_key = os.environ.get("TAVILY_API_KEY", "").strip()
    if not gemini_key:
        print("[ERROR] GEMINI_API_KEY is not set.")
        return 1
    if not tavily_key:
        print("[ERROR] TAVILY_API_KEY is not set.")
        return 1

    client = genai.Client(api_key=gemini_key)
    tavily = TavilyClient(api_key=tavily_key)

    print(f"[Stage 0] Parsing verbatim article: {target_url}")
    article = parse_article_to_sections(target_url, tavily=tavily, client=client)
    print(
        f"[Stage 0] title={article['title']} | sections={len(article['sections'])} | "
        f"prose_words={article['prose_words']} | code_blocks={article['code_count']}"
    )
    if not article["sections"]:
        print("[FAIL] Parser found 0 sections in article.")
        return 2 if strict_gate else 1

    # Universal hollow-parse guard: catch footer/nav dumps on any site before running LLMs
    total_list_items = sum(
        len(b.get("items", []))
        for s in article["sections"]
        for b in s.get("blocks", [])
        if b.get("type") == "list"
    )
    link_list_items = sum(
        1
        for s in article["sections"]
        for b in s.get("blocks", [])
        if b.get("type") == "list"
        for it in b.get("items", [])
        if re.match(r"^\[[^\]]+\]\(https?://", str(it).strip())
    )
    if (
        article["code_count"] == 0
        and article["prose_words"] < 180
        and total_list_items >= 5
        and (link_list_items / max(1, total_list_items)) >= 0.55
    ):
        print(
            f"[FAIL] Hollow/chrome-only parse detected (prose_words={article['prose_words']}, "
            f"link_list_items={link_list_items}/{total_list_items}). Refusing to generate teardown."
        )
        return 2 if strict_gate else 1

    print("[Stage 0.5] Running Technical Depth Gate...")
    accepted, gate_cat, gate_score, gate_reason = stage_0_5_depth_gate(client, article)
    status_lbl = "ACCEPT" if accepted else "REJECT"
    print(f"[Stage 0.5] {status_lbl} ({gate_cat}, score={gate_score}/10): {gate_reason}")
    if not accepted:
        if strict_gate:
            return 2
        print("[Stage 0.5] Continuing anyway because manual/--local mode is active.")

    print("[Stage 1] Running Concept & Doc Scout (Tavily)...")
    verified_docs = stage_1_scout_docs(client, tavily, article)
    allowed_urls = extract_allowed_urls(target_url, verified_docs, article["source_urls"])
    print(f"[Stage 1] {len(verified_docs)} authoritative docs verified.")

    print("[Stage 1.5] Building Valence Research Dossier (adaptive + live HTTP check)...")
    research_dossier_md, allowed_urls, valence_log_entry = stage_1_5_build_research_dossier(
        client, tavily, article, allowed_urls
    )
    print(f"[Stage 1.5] Dossier ready ({len(research_dossier_md)} chars).")

    print("[Stage 2] Annotating sections in batches (up to 6 per call)...")
    annotations: Dict[str, str] = {}
    already_explained: List[str] = []
    batch_size = 6
    sections_all = article["sections"]
    allowed_list_str = "\n".join(f"- {u}" for u in sorted(allowed_urls)[:25]) or "(none)"
    for b_start in range(0, len(sections_all), batch_size):
        batch = sections_all[b_start : b_start + batch_size]
        b_end = b_start + len(batch)
        print(f"  [Batch {b_start + 1}-{b_end}/{len(sections_all)}] Annotating {len(batch)} section(s)...", flush=True)
        batch_blocks = []
        for s in batch:
            body_txt = render_section_verbatim(s).strip()[:12000]
            batch_blocks.append(f"### SECTION id=\"{s['id']}\" heading=\"{s['heading']}\"\n{body_txt}")
        prior_str = "\n".join(already_explained[-12:]) or "(none yet)"
        docs_ctx = "\n".join(
            f"- {d['concept']}: {d['title']} ({d['url']})\n  Snippet: {d.get('snippet', '')[:280]}"
            for d in verified_docs
        ) or "(none)"
        b_prompt = f"""You are a senior threat-research mentor annotating an article in Valence.
Article: {article['title']}
Already explained earlier (do NOT repeat these concepts):
{prior_str}

Verified Official Docs (use these snippets for grounding):
{docs_ctx}

Allowed external URLs (only link URLs from this list; NEVER invent URLs):
{allowed_list_str}

For EACH section below, write 1 crisp, high-signal technical note (max 2-3 short lines, zero filler, zero em dashes) explaining the non-obvious mechanism, trust boundary, or failure mode.
GROUNDING RULE: If a technical claim is NOT directly backed by the section text or the verified doc snippets above, append `(general reasoning, verify)` at the end of that claim.
Return empty string "" for sections that need no annotation (e.g. generic intro, pure IOC tables, or vendor marketing).

Return JSON ONLY mapping each exact section id to its note string:
{{"<section_id>": "<markdown note or empty string>", ...}}

Sections:
""" + "\n\n".join(batch_blocks)
        parsed_batch: Dict[str, Any] = {}
        try:
            raw_b = call_gemini(client, b_prompt, json_mode=True, temperature=0.2)
            cand = extract_json_payload(raw_b)
            if isinstance(cand, dict):
                parsed_batch = cand
        except Exception as exc:
            print(f"  [Stage 2] Batch parse error ({exc}); falling back per-section...", flush=True)

        for offset, sec in enumerate(batch):
            if parsed_batch and sec["id"] in parsed_batch:
                raw_note = _de_em_dash(str(parsed_batch.get(sec["id"]) or "").strip())
                note = strip_unverified_links(raw_note, allowed_urls) if raw_note else ""
            else:
                spine = _build_global_spine(article, b_start + offset)
                note = agent_2_annotate_section(
                    client,
                    sec,
                    verified_docs,
                    allowed_urls,
                    article["title"],
                    global_spine=spine,
                    already_explained=already_explained,
                )
            annotations[sec["id"]] = note
            if note:
                first_line = note.splitlines()[0].strip().lstrip("-* ")[:180]
                terms = sorted(set(re.findall(r"`([A-Za-z0-9_.:/\\-]{4,48})`", note)))[:10]
                lens_m = re.match(r"^\*\*(.+?):\*\*", first_line)
                lens_tag = f" [lens: {lens_m.group(1)}]" if lens_m else ""
                terms_tag = f" [covered: {', '.join(terms)}]" if terms else ""
                already_explained.append(f"[{sec['heading']}]{lens_tag} {first_line}{terms_tag}")
        time.sleep(MIN_WORDS_BETWEEN_CALLS_SLEEP)

    print(f"[Stage 3 & 4] Running Beginner-Reader Loop (max {MAX_GAP_ROUNDS} rounds)...")
    qa_history: Dict[str, List[Dict[str, str]]] = {}
    sections_by_id = {s["id"]: s for s in article["sections"]}
    gap_rounds_run = 0
    remaining_questions = 0

    for rnd in range(1, MAX_GAP_ROUNDS + 1):
        gap_rounds_run = rnd
        questions = agent_3_beginner_reader(client, article["sections"], annotations, qa_history, rnd)
        remaining_questions = len(questions)
        print(f"  [Round {rnd}] Beginner-Reader raised {len(questions)} question(s).")
        if not questions:
            break

        for q_item in questions:
            sid = q_item["section_id"]
            q_text = q_item["question"]
            new_doc: Optional[Dict[str, str]] = None
            if q_item["route"] == "scout" and q_item["search_query"]:
                doc = search_verified_doc(tavily, q_text[:60], q_item["search_query"], target_url)
                if doc:
                    new_doc = doc
                    if all(d["url"] != doc["url"] for d in verified_docs):
                        verified_docs.append(doc)
                        allowed_urls.add(doc["url"].rstrip("/.,;"))
                    print(f"    [Scout] Fetched doc for '{sid}': {doc['url']}")

            ans = agent_4_answer_question(
                client,
                sections_by_id[sid],
                annotations.get(sid, ""),
                q_text,
                verified_docs,
                allowed_urls,
                new_doc=new_doc,
            )
            if _is_non_answer(ans) and new_doc is None:
                print(f"    [Drop Non-Answer] Skipped unresolved Q in '{sid}': {q_text[:60]}")
            else:
                qa_history.setdefault(sid, []).append({"question": q_text, "answer": ans})
            time.sleep(MIN_WORDS_BETWEEN_CALLS_SLEEP)

        # After resolving final round's questions, check count cleanly
        if rnd == MAX_GAP_ROUNDS:
            final_check = agent_3_beginner_reader(
                client, article["sections"], annotations, qa_history, rnd + 1
            )
            remaining_questions = len(final_check)
            print(f"  [Post-Round {rnd}] Remaining open questions: {remaining_questions}")

    print("[Stage 5] Building companion sections & Mac Lab (with CRITIC tool gate)...")
    prev_recall = get_previous_recall_block() if local_out is None else "First teardown: no prior recall yet."
    companion = agent_5_build_companion(client, article, verified_docs, allowed_urls, prev_recall)

    print("[Stage 6] Assembling final verbatim-annotated teardown...")
    final_md = assemble_markdown(
        article,
        verified_docs,
        annotations,
        qa_history,
        companion,
        gap_rounds_run=gap_rounds_run,
        remaining_questions=remaining_questions,
        research_dossier_md=research_dossier_md,
    )

    if local_out is not None:
        local_out.parent.mkdir(parents=True, exist_ok=True)
        local_out.write_text(final_md, encoding="utf-8")
        print(f"[DONE] Local test teardown written to: {local_out}")
        return 0

    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    TEARDOWNS_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"{date_str}-{slugify(article['title'])}.md"
    out_path = TEARDOWNS_DIR / filename
    out_path.write_text(final_md, encoding="utf-8")

    seen = load_seen_urls()
    if target_url not in seen:
        seen.append(target_url)
    save_seen_urls(seen)

    if valence_log_entry:
        append_primitives_log(valence_log_entry)
        print(f"[Valence] Appended primitive entry to {PRIMITIVES_LOG_FILE.name}")
    total_qa = sum(len(v) for v in qa_history.values())
    read_mins = max(1, round(article["prose_words"] / 225))
    update_readme_index(
        f"teardowns/{filename}",
        article["title"],
        date_str,
        f"~{read_mins} min · {len(verified_docs)} docs · {total_qa} Q&As",
    )
    print(f"[DONE] Saved {out_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Threat Research Teardown Pipeline v8")
    parser.add_argument("--local", help="Run locally on a single URL without touching repo files.")
    parser.add_argument("--out", default="/tmp/teardown_v7.md", help="Output path for --local mode.")
    parser.add_argument("--sync-readme", action="store_true", help="Prune dead teardown links from README.md and exit.")
    args = parser.parse_args()

    if args.sync_readme:
        prune_readme_index()
        return 0

    if args.local:
        return run_pipeline(args.local.strip(), local_out=Path(args.out))

    manual_url = os.environ.get("MANUAL_URL", "").strip()
    if manual_url:
        return run_pipeline(manual_url)

    seen_list = load_seen_urls()
    seen_set = set(seen_list)
    candidates = fetch_rss_candidates(seen_set, max_candidates=MAX_CANDIDATES_PER_RUN)
    if not candidates:
        print("[INFO] No unseen RSS candidate found.")
        return 0

    for attempt, candidate in enumerate(candidates, 1):
        print(f"[RSS] Candidate {attempt}/{len(candidates)}: {candidate}")
        rc = run_pipeline(candidate, strict_gate=True)
        if rc == 0:
            return 0
        if rc == 2:
            print(f"[RSS] Marking rejected/empty URL as seen: {candidate}")
            seen_list.append(candidate)
            save_seen_urls(seen_list)
            continue
        return rc

    print(f"[INFO] Checked {len(candidates)} candidate(s); none passed Stage 0.5 depth gate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())