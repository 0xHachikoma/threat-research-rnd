#!/usr/bin/env python3
"""
Valence library: the knowledge tree behind the teardowns.

One article -> one case card -> findings, each linked to a primitive (why it broke)
and to discovery moves (how it was found). Primitives the model invents start as
"proposed"; you decide what stays:

    python3 scripts/library.py list
    python3 scripts/library.py accept <id>
    python3 scripts/library.py rename <id> "New name"
    python3 scripts/library.py merge <from_id> <into_id>
    python3 scripts/library.py file "<words from a finding title>" <primitive_id>
    python3 scripts/library.py queue
"""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple
from urllib.parse import urlparse


DEFAULT_LIBRARY = Path(__file__).resolve().parent.parent / "data" / "library.json"

MAX_LINKS = 5
LINK_CHARS = 5000
ARTICLE_CHARS = 80000
MAX_FINDINGS = 5
MAX_MOVES = 4
MAX_EXAMPLES = 12

_SKIP_HOSTS = (
    "x.com", "twitter.com", "linkedin.com", "facebook.com", "instagram.com", "youtube.com",
    "youtu.be", "reddit.com", "t.co", "web-assets", "fonts.googleapis.com",
)
_SKIP_PATH = re.compile(r"(?i)(request-demo|/demo\b|/pricing|/careers|/contact|/subscribe|\.(png|jpe?g|gif|webp|svg|mp4|zip)$)")


def load(path: Path = DEFAULT_LIBRARY) -> Dict[str, Any]:
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
    else:
        data = {}
    for key in ("primitives", "moves", "cases"):
        data.setdefault(key, {})
    data.setdefault("corrections", [])
    return data


def save(lib: Dict[str, Any], path: Path = DEFAULT_LIBRARY) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(lib, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:48].strip("-")


# ---------------------------------------------------------------------------
# Follow the article's own citations
# ---------------------------------------------------------------------------


def cited_links(article: Dict[str, Any]) -> List[Tuple[str, str]]:
    """(url, anchor text): body links in reading order first, then links from reference lists."""
    found: List[Tuple[str, str]] = []
    seen = {article["url"].split("#")[0].rstrip("/")}

    def add(url: str, label: str) -> None:
        url = url.split("#")[0].rstrip(".,;")
        parsed = urlparse(url)
        host = parsed.netloc.lower().replace("www.", "")
        if parsed.scheme != "https" or url.rstrip("/") in seen:
            return
        if any(host == h or host.endswith("." + h) or h in host for h in _SKIP_HOSTS if "." in h):
            return
        if parsed.path in ("", "/") or _SKIP_PATH.search(parsed.path):
            return
        seen.add(url.rstrip("/"))
        found.append((url, label[:90]))

    for sec in article["sections"]:
        for block in sec["blocks"]:
            if block["type"] in ("image", "video", "code"):
                continue
            text = "\n".join(block.get("items", [])) if block["type"] == "list" else block.get("text", "")
            for label, url in re.findall(r"\[([^\]]+)\]\((https://[^\s)]+)\)", text):
                add(url, label)
    for url in sorted(article.get("source_urls", [])):
        add(url, "")
    return found[:40]


def _raw_form(url: str) -> str:
    """Code hosts render diffs and files with scripts, so ask for the plain text form."""
    m = re.match(r"https://github\.com/([^/]+/[^/]+)/(pull|commit)/([0-9a-f]+)/?$", url)
    if m:
        return f"{url.rstrip('/')}.diff"
    m = re.match(r"https://github\.com/([^/]+/[^/]+)/blob/(.+)$", url)
    if m:
        return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}"
    return url


def fetch_text(url: str, headers: Dict[str, str], find_container: Callable) -> str:
    # Imported here so the curation commands run on a plain python3 with nothing installed
    import requests
    from bs4 import BeautifulSoup

    from safe_http import UnsafeUrlError, safe_get

    try:
        resp = safe_get(_raw_form(url), headers=headers, timeout=15, max_bytes=2 * 1024 * 1024)
    except (requests.RequestException, UnsafeUrlError):
        return ""
    ctype = resp.headers.get("Content-Type", "").lower()
    if resp.status_code != 200 or not any(t in ctype for t in ("html", "text/", "json")):
        return ""
    if "charset" not in ctype:
        resp.encoding = resp.apparent_encoding
    if "html" not in ctype:
        return resp.text[:LINK_CHARS]
    soup = BeautifulSoup(resp.text, "html.parser")
    node = find_container(soup)
    for bad in node.select("script, style, nav, footer, header, form, noscript"):
        bad.decompose()
    text = re.sub(r"[ \t]+", " ", node.get_text("\n", strip=True))
    return text[:LINK_CHARS] if len(text) > 200 else ""


def follow_links(
    article: Dict[str, Any],
    ask_json: Callable[[str], Any],
    headers: Dict[str, str],
    find_container: Callable,
) -> List[Dict[str, str]]:
    links = cited_links(article)
    if not links:
        return []
    listing = "\n".join(f"{i}. {label or '(no anchor)'} | {url}" for i, (url, label) in enumerate(links, 1))
    picked: List[int] = []
    try:
        out = ask_json(
            f"""An article titled "{article['title']}" cites these links.
Pick up to {MAX_LINKS} that best explain the technical mechanism or how it was discovered:
prior research it builds on, the fix or patch, source code, tool documentation.
Skip news, marketing, homepages and unrelated items.
Return JSON only: {{"pick": [numbers, most useful first]}}

{listing}"""
        )
        picked = [int(n) for n in out.get("pick", []) if 1 <= int(n) <= len(links)]
    except Exception as exc:
        print(f"[Library] Link picking failed ({exc}); using first {MAX_LINKS}.")
    picked = picked or list(range(1, min(len(links), MAX_LINKS) + 1))

    pages: List[Dict[str, str]] = []
    for n in picked[:MAX_LINKS]:
        url, label = links[n - 1]
        text = fetch_text(url, headers, find_container)
        print(f"[Library] {'read' if text else 'could not read'}: {url}")
        if text:
            pages.append({"url": url, "label": label or url, "text": text})
    return pages


# ---------------------------------------------------------------------------
# Case card
# ---------------------------------------------------------------------------


def _norm(text: str) -> str:
    text = re.sub(r"\]\([^)]*\)", "", text)
    text = text.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    return re.sub(r"[\s`*_\[\]\"]+", "", text.lower())


def _catalog(entries: Dict[str, Any]) -> str:
    return "\n".join(f"- {k}: {v['name']}. {v.get('idea', '')}" for k, v in sorted(entries.items())) or "(none yet)"


def _propose(entries: Dict[str, Any], new: Any) -> str:
    """Record a primitive the list does not cover yet. You decide whether it stays."""
    if not isinstance(new, dict):
        return ""
    name = str(new.get("name") or "").strip()
    key = _slug(name)
    if key and key not in entries:
        entries[key] = {"name": name, "nickname": str(new.get("nickname") or "").strip(),
                        "idea": str(new.get("idea") or "").strip(),
                        "question": str(new.get("question") or "").strip(), "status": "proposed"}
    return key


def _rows(reply: Any, key: str) -> List[Dict[str, Any]]:
    """The model sometimes returns the bare list instead of {key: list}."""
    rows = reply if isinstance(reply, list) else (reply or {}).get(key)
    return [r for r in rows or [] if isinstance(r, dict)]


def refile(lib: Dict[str, Any], ask_json: Callable[[str], Any]) -> None:
    """Re-file every saved card, for example after you edit the primitive list."""
    for case in lib["cases"].values():
        findings = case["findings"]
        filed = _file(findings, [f["how_found"] for f in findings], lib, ask_json)
        for finding, choice in zip(findings, filed):
            finding["primitive"] = choice["primitive"] or finding["primitive"]
            finding["moves"] = choice["moves"] or finding["moves"]
    used = {f["primitive"] for c in lib["cases"].values() for f in c["findings"]}
    for key in [k for k, v in lib["primitives"].items() if v["status"] == "proposed" and k not in used]:
        del lib["primitives"][key]


def _findings_prompt(article: Dict[str, Any], sources_block: str) -> str:
    return f"""List the real findings of this security article for a personal research library.
First fill "mistakes": every distinct thing that broke or was abused anywhere in SOURCE [0], one short
line each. Read to the end and check each stage the article describes: delivery, execution, persistence,
evasion, access and impact.
Then write 1 to {MAX_FINDINGS} findings that cover those mistakes. Merge lines that share the same reason,
keep lines with different reasons apart, and never add filler.
Findings come ONLY from SOURCE [0], the article. The other sources are background: never turn their
research into a finding of this article.
A primitive is why it broke, stated so it applies to any product: no product names, flags, CVEs
or file names. Plain words. No em dashes.

Return JSON only:
{{"mistakes": ["short line"],
"findings": [{{
  "title": "short plain title",
  "quote": "one sentence copied exactly, character for character, from SOURCE [0] that shows it",
  "what_happened": "2 plain sentences",
  "broken_assumption": "1 sentence: what the builder or defender believed that was false",
  "primitive": {{"nickname": "2 or 3 memorable words", "name": "...", "idea": "1 sentence", "question": "question to ask of any system"}}
}}],
"read_next": [{{"source": 1, "why": "what it adds"}}]}}

{sources_block}
"""


def _discovery_prompt(findings: List[Dict[str, Any]], sources_block: str) -> str:
    items = "\n".join(f"{i}. {f['title']}" for i, f in enumerate(findings, 1))
    return f"""For each finding below, reconstruct HOW the researchers or analysts found it, as a playbook
another researcher could reuse. List every step a source says they took, in order, including what
prompted the search, what caught their eye, control tests, dead ends and how they scaled it up.
Only what a source says. A description of the technique or of what an attacker can do is NOT a
discovery step; if a source only explains techniques, return an empty list. Each step needs a "quote" copied exactly, character for character
(under 200 characters), and "source" (the SOURCE number it came from). If no source says, return
an empty list for that finding. For an incident report, give how the analysts uncovered it.
Plain words. No em dashes.

Findings:
{items}

Return JSON only: {{"discovery": [{{"finding": 1, "steps": [{{"step": "...", "quote": "...", "source": 0}}]}}]}}

{sources_block}
"""


def _remember(lib: Dict[str, Any], finding: Dict[str, Any], wrong: str, right: str) -> None:
    """Keep your correction as a worked example for future filing."""
    text = f"{finding.get('what_happened', '')} Failed assumption: {finding.get('broken_assumption', '')}"
    rest = [c for c in lib.setdefault("corrections", []) if c["finding"] != text]
    lib["corrections"] = rest + [{"finding": text, "wrong": wrong, "right": right}]


def _examples(lib: Dict[str, Any]) -> str:
    rows = [c for c in lib.get("corrections", []) if c["right"] in lib["primitives"]][-MAX_EXAMPLES:]
    if not rows:
        return ""
    lines = "\n".join(f"- {c['finding'][:300]} => {c['right']} (not {c['wrong']})" for c in rows)
    return f"\nThe reader corrected these earlier filings. Judge new findings the same way:\n{lines}\n"


def _file(findings: List[Dict[str, Any]], steps: List[List[Dict[str, Any]]], lib: Dict[str, Any],
          ask_json: Callable[[str], Any]) -> List[Dict[str, Any]]:
    """Choosing from a list is far more reliable than inventing names while reading."""
    # Proposed entries are offered too, so a new primitive can collect more articles before you review it
    known = {k: lib[k] for k in ("primitives", "moves")}
    items = "\n".join(
        f"{i}. {f.get('what_happened', '')} Failed assumption: {f.get('broken_assumption', '')} "
        f"How it was found: {'; '.join(s['step'] for s in steps[i - 1]) or 'not stated'}"
        for i, f in enumerate(findings, 1)
    )
    prompt = f"""File each finding in a research library.
PRIMITIVE: ignore product, platform and technique and ask only which underlying reason this is an
example of. A more specific or product flavoured version of a listed primitive IS that primitive.
The list is not complete and may grow to any size. Answer "NONE" when no listed reason really
explains it: a forced fit is worse than a new primitive.
MOVES: the listed moves that mattered most to the discovery, at most {MAX_MOVES}, most important first.

Primitives:
{_catalog(known['primitives'])}

Moves:
{_catalog(known['moves'])}
{_examples(lib)}
Findings:
{items}

Return JSON only: {{"filed": [{{"finding": 1, "primitive": "id or NONE", "moves": ["id"], "because": "1 sentence"}}]}}"""
    out: List[Dict[str, Any]] = [{"primitive": "", "moves": []} for _ in findings]
    try:
        for row in _rows(ask_json(prompt), "filed"):
            n = int(row.get("finding", 0))
            if 1 <= n <= len(findings):
                if row.get("primitive") in known["primitives"]:
                    out[n - 1]["primitive"] = row["primitive"]
                out[n - 1]["moves"] = list(dict.fromkeys(m for m in row.get("moves") or [] if m in known["moves"]))[:MAX_MOVES]
    except Exception as exc:
        print(f"[Library] Filing call failed ({exc}); primitives stay proposed.")
    return out


def _check_steps(raw_steps: Any, sources: List[str], urls: List[str]) -> List[Dict[str, Any]]:
    """Keep a quote only if it really appears in the source it names."""
    steps = []
    for step in raw_steps or []:
        if not isinstance(step, dict) or not step.get("step"):
            continue
        quote = " ".join(str(step.get("quote") or "").split())
        try:
            src = int(step.get("source") or 0)
        except (TypeError, ValueError):
            src = 0
        ok = len(_norm(quote)) >= 20 and 0 <= src < len(sources) and _norm(quote) in _norm(sources[src])
        steps.append({
            "step": " ".join(str(step["step"]).split()),
            "quote": quote if ok else "",
            "source": urls[src] if ok else "",
            "checked": ok,
        })
    return steps


def build_case(
    article: Dict[str, Any],
    article_text: str,
    pages: List[Dict[str, str]],
    lib: Dict[str, Any],
    ask_json: Callable[[str], Any],
    path: str,
) -> Dict[str, Any]:
    sources = [article_text[:ARTICLE_CHARS]] + [p["text"] for p in pages]
    urls = [article["url"]] + [p["url"] for p in pages]
    block = "\n\n".join(f"SOURCE [{i}] {urls[i]}\n{text}" for i, text in enumerate(sources))

    out = ask_json(_findings_prompt(article, block))
    raws = [r for r in _rows(out, "findings") if r.get("title")][:MAX_FINDINGS]
    if not raws:
        raise ValueError("model returned no findings")

    steps: List[List[Dict[str, Any]]] = [[] for _ in raws]
    try:
        for row in _rows(ask_json(_discovery_prompt(raws, block)), "discovery"):
            n = int(row.get("finding", 0))
            if 1 <= n <= len(raws):
                steps[n - 1] = _check_steps(row.get("steps"), sources, urls)
    except Exception as exc:
        print(f"[Library] Discovery call failed ({exc}).")

    findings = []
    for raw, how, filed in zip(raws, steps, _file(raws, steps, lib, ask_json)):
        findings.append({
            "title": str(raw["title"]).strip(),
            "what_happened": str(raw.get("what_happened") or "").strip(),
            "broken_assumption": str(raw.get("broken_assumption") or "").strip(),
            "primitive": filed["primitive"] or _propose(lib["primitives"], raw.get("primitive")),
            "how_found": how,
            "moves": filed["moves"],
        })
        quote = " ".join(str(raw.get("quote") or "").split())
        if len(_norm(quote)) >= 20 and _norm(quote) in _norm(sources[0]):
            findings[-1]["evidence"] = quote

    read_next = []
    for item in (out.get("read_next") if isinstance(out, dict) else None) or []:
        try:
            n = int(item.get("source"))
        except (TypeError, ValueError, AttributeError):
            continue
        if 1 <= n <= len(pages):
            read_next.append({"url": pages[n - 1]["url"], "label": pages[n - 1]["label"], "why": str(item.get("why") or "")})

    previous = lib["cases"].get(article["url"], {})
    dismissed = set(previous.get("dismissed", []))
    for finding in findings:
        if finding["primitive"] in dismissed:
            finding["primitive"] = ""
    filed = {f["primitive"] for f in findings}
    mine = [f for f in previous.get("findings", [])
            if (f.get("added_by") == "reader" or f.get("filed_by") == "reader")
            and f["primitive"] and f["primitive"] not in filed]
    titles = {f["title"] for f in mine}
    findings = [f for f in findings if f["primitive"] or f["title"] not in titles] + mine

    case = {
        "title": article["title"],
        "url": article["url"],
        "path": path,
        "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "findings": findings,
        "read_next": read_next,
        "links_read": [p["url"] for p in pages],
    }
    if dismissed:
        case["dismissed"] = sorted(dismissed)
    lib["cases"][article["url"]] = case
    _drop_unused_proposals(lib)
    return case


def render_case(case: Dict[str, Any], lib: Dict[str, Any]) -> str:
    out = ["## Case Card"]
    for f in case["findings"]:
        out.append(f"### {f['title']}")
        out.append(f["what_happened"])
        out.append(f"**The assumption that failed:** {f['broken_assumption']}")
        prim = lib["primitives"].get(f["primitive"])
        if prim:
            tag = "" if prim["status"] == "accepted" else f" ({prim['status']})"
            out.append(f"**Primitive:** {prim['name']}{tag}. {prim.get('idea', '')}")
            if prim.get("question"):
                out.append(f"**Ask of any system:** {prim['question']}")
        names = [lib["moves"][m]["name"] for m in f["moves"] if m in lib["moves"]]
        if names:
            out.append("**Moves:** " + "; ".join(names))
        if f["how_found"]:
            lines = []
            for i, s in enumerate(f["how_found"], 1):
                if s["checked"]:
                    lines.append(f"{i}. {s['step']} ([source]({s['source']}): \"{s['quote']}\")")
                else:
                    lines.append(f"{i}. {s['step']} (model's reading, no matching quote)")
            out.append("**How they found it:**\n\n" + "\n".join(lines))
        else:
            out.append("**How they found it:** none of the sources read say.")
    if case["read_next"]:
        out.append("### Read next\n\n" + "\n".join(f"- [{r['label']}]({r['url']}): {r['why']}" for r in case["read_next"]))
    return "\n\n".join(p for p in out if p).replace("\u2014", ":")


_NOT_ARTICLES = ("github.com", "githubusercontent.com", "docs.aws.amazon.com", "learn.microsoft.com",
                 "developer.apple.com", "developer.mozilla.org", "man7.org", "web.archive.org", "wikipedia.org")


def queue(lib: Dict[str, Any], seen: Any) -> List[str]:
    """Articles your filed articles told you to read next: citation chaining."""
    done = {u.rstrip("/") for u in seen} | {u.rstrip("/") for u in lib["cases"]}
    out: List[str] = []
    for case in reversed(list(lib["cases"].values())):
        for item in case.get("read_next", []):
            url = item["url"].rstrip("/")
            host = urlparse(url).netloc.lower()
            skip = host.startswith(("docs.", "support.", "threats.")) or any(host == h or host.endswith("." + h) for h in _NOT_ARTICLES + ("lolrmm.io",))
            if url not in done and item["url"] not in out and not skip:
                out.append(item["url"])
    return out


def rerender(lib: Dict[str, Any], root: Path) -> None:
    """Rewrite the Case Card inside each teardown after the library changes."""
    for case in lib["cases"].values():
        page = root / case.get("path", "")
        if not page.is_file():
            continue
        text = page.read_text(encoding="utf-8")
        start = text.find("## Case Card")
        end = text.find("\n\n---\n", start)
        if start == -1 or end == -1:
            continue
        page.write_text(text[:start] + render_case(case, lib) + text[end:], encoding="utf-8")


# ---------------------------------------------------------------------------
# Curation: the human bit
# ---------------------------------------------------------------------------


def _replace_in_cases(lib: Dict[str, Any], kind: str, old: str, new: str) -> None:
    for case in lib["cases"].values():
        for f in case["findings"]:
            if kind == "primitives" and f["primitive"] == old:
                f["primitive"] = new
            elif kind == "moves" and old in f["moves"]:
                f["moves"] = sorted({new if m == old else m for m in f["moves"]})


FIELD_LIMITS = {"nickname": (3, 40), "name": (10, 140), "idea": (10, 240), "question": (10, 160)}


def check_fields(raw: Any) -> Tuple[Dict[str, str], List[str]]:
    """The only shape a primitive can have. The same rules run in the page."""
    raw = raw if isinstance(raw, dict) else {}
    fields = {k: " ".join(str(raw.get(k) or "").replace("\u2014", ":").split()) for k in FIELD_LIMITS}
    errors = [f"{k}: {low} to {high} characters" for k, (low, high) in FIELD_LIMITS.items()
              if not low <= len(fields[k]) <= high]
    if not 2 <= len(fields["nickname"].split()) <= 4:
        errors.append("nickname: 2 to 4 words")
    if not fields["question"].endswith("?"):
        errors.append("question: must end with ?")
    if any(re.search(r"(?i)CVE-\d{4}-\d+", v) for v in fields.values()):
        errors.append("no CVE numbers: state the mistake so it applies to any product")
    return fields, errors


def _finding(lib: Dict[str, Any], url: str, title: str) -> Dict[str, Any]:
    for f in lib["cases"].get(url, {}).get("findings", []):
        if f["title"] == title:
            return f
    raise ValueError("that finding no longer exists")


def _drop_unused_proposals(lib: Dict[str, Any]) -> None:
    used = {f["primitive"] for c in lib["cases"].values() for f in c["findings"]}
    for key in [k for k, v in lib["primitives"].items() if v["status"] == "proposed" and k not in used]:
        del lib["primitives"][key]


def _tidy(lib: Dict[str, Any], draft: Dict[str, Any], ask_json: Callable[[str], Any]) -> None:
    examples = "\n".join(f"- {v.get('nickname')} | {v['name']} | {v.get('idea')} | {v.get('question')}"
                         for v in lib["primitives"].values() if v["status"] != "proposed")
    prompt = f"""A reader wrote a primitive (the underlying reason something broke) for their research library.
Fix spelling, grammar and style so it matches the other entries. Keep the reader's idea: do not replace it with
your own. No product names or CVE numbers. No em dashes. The nickname is 2 to 4 words and the question ends with ?.
In "note", say in one sentence if the passage does not support the idea, otherwise leave it empty.

Existing entries (nickname | name | idea | question):
{examples}

The reader's passage: {draft['quote'] or '(none)'}
The reader's entry: {json.dumps(draft['mine'])}

Return JSON only: {{"nickname": "", "name": "", "idea": "", "question": "", "note": ""}}"""
    try:
        reply = ask_json(prompt)
        fields, errors = check_fields(reply)
        if not errors:
            draft["suggested"] = fields
            draft["note"] = str(reply.get("note") or "")
    except Exception as exc:
        print(f"[Library] Tidy call failed ({exc}).")


def _place(lib: Dict[str, Any], draft: Dict[str, Any], key: str) -> None:
    """Attach the reader's finding (existing or missed) to a primitive."""
    case = lib["cases"][draft["url"]]
    if draft["finding"]:
        finding = _finding(lib, draft["url"], draft["finding"])
        _remember(lib, finding, finding["primitive"], key)
        finding["primitive"] = key
        finding["filed_by"] = "reader"
    else:
        finding = {"title": draft["mine"]["nickname"], "what_happened": draft["quote"],
                   "broken_assumption": draft["mine"]["name"], "primitive": key,
                   "how_found": [], "moves": [], "added_by": "reader"}
        case["findings"].append(finding)
        _remember(lib, finding, "none", key)
    if draft["quote"]:
        finding["evidence"] = draft["quote"]


def apply(lib: Dict[str, Any], action: Dict[str, Any], ask_json: Callable[[str], Any] | None = None) -> str:
    """One decision made on the page. Raises ValueError with a message the reader can act on."""
    kind = action.get("do")
    drafts = lib.setdefault("drafts", {})
    url, title, key = (str(action.get(k) or "") for k in ("url", "finding", "primitive"))
    if kind == "accept":
        if key not in lib["primitives"]:
            raise ValueError("unknown primitive")
        if action.get("fields"):
            fields, errors = check_fields(action["fields"])
            if errors:
                raise ValueError("; ".join(errors))
            lib["primitives"][key].update(fields)
        lib["primitives"][key]["status"] = "accepted"
        return f"accepted {key}"
    if kind == "dismiss":
        finding = _finding(lib, url, title)
        old = finding["primitive"]
        finding["dismissed"] = sorted({*finding.get("dismissed", []), old} - {""})
        finding["primitive"] = ""
        case = lib["cases"][url]
        case["dismissed"] = sorted({*case.get("dismissed", []), old} - {""})
        _drop_unused_proposals(lib)
        return f"dismissed {old} for this article"
    if kind == "submit":
        if url and url not in lib["cases"]:
            raise ValueError("unknown article")
        if not url and (title or action.get("into")):
            raise ValueError("choose an article to file under an existing primitive")
        quote = " ".join(str(action.get("quote") or "").split())[:600]
        into = str(action.get("into") or "")
        if title:
            _finding(lib, url, title)
        if into:
            if into not in lib["primitives"]:
                raise ValueError("unknown primitive")
            if not title and len(quote) < 20:
                raise ValueError("select the passage that shows it")
            entry = lib["primitives"][into]
            mine = {"nickname": entry.get("nickname") or entry["name"], "name": entry["name"]}
            _place(lib, {"url": url, "finding": title, "quote": quote, "mine": mine}, into)
            _drop_unused_proposals(lib)
            return f"filed under {into}"
        fields, errors = check_fields(action.get("fields"))
        if errors:
            raise ValueError("; ".join(errors))
        ident = f"d{int(datetime.now(timezone.utc).timestamp() * 1000)}"
        while ident in drafts:
            ident += "x"
        drafts[ident] = {"url": url, "finding": title, "quote": quote, "mine": fields, "suggested": None, "note": ""}
        if ask_json:
            _tidy(lib, drafts[ident], ask_json)
        return "saved, waiting for your approval"
    if kind in ("approve", "discard"):
        draft = drafts.get(str(action.get("draft") or ""))
        if not draft:
            raise ValueError("that draft no longer exists")
        if kind == "approve":
            fields = (draft["suggested"] if action.get("use") == "suggested" else None) or draft["mine"]
            new = _slug(fields["nickname"])
            if new in lib["primitives"]:
                raise ValueError(f"'{fields['nickname']}' already exists: add to it instead")
            lib["primitives"][new] = {**fields, "status": "accepted", "added_by": "reader"}
            if draft["url"]:
                _place(lib, {**draft, "mine": fields}, new)
            _drop_unused_proposals(lib)
        del drafts[str(action["draft"])]
        return kind + "d"
    raise ValueError("unknown action")


def main(argv: List[str]) -> int:
    path = DEFAULT_LIBRARY
    if argv[:1] == ["--library"]:
        path, argv = Path(argv[1]), argv[2:]
    lib = load(path)
    cmd, args = (argv[0], argv[1:]) if argv else ("list", [])
    if cmd == "list":
        for kind in ("primitives", "moves"):
            print(f"\n{kind.upper()} ({len(lib[kind])})")
            for key, entry in sorted(lib[kind].items()):
                uses = sum(
                    1 for c in lib["cases"].values() for f in c["findings"]
                    if (f["primitive"] == key if kind == "primitives" else key in f["moves"])
                )
                print(f"  [{entry['status']:8}] {uses:2}x {key}: {entry['name']}")
        print(f"\nCASES: {len(lib['cases'])}")
        return 0
    if cmd == "queue":
        print("\n".join(queue(lib, [])) or "(empty)")
        return 0
    if cmd == "file" and len(args) == 2 and args[1] in lib["primitives"]:
        hits = [f for c in lib["cases"].values() for f in c["findings"] if args[0].lower() in f["title"].lower()]
        if len(hits) != 1:
            print(f"{len(hits)} findings match: " + "; ".join(h["title"] for h in hits))
            return 1
        _remember(lib, hits[0], hits[0]["primitive"], args[1])
        hits[0]["primitive"] = args[1]
        save(lib, path)
        rerender(lib, path.resolve().parent.parent)
        print(f"filed '{hits[0]['title']}' under {args[1]}")
        return 0
    kind = next((k for k in ("primitives", "moves") if args and args[0] in lib[k]), None)
    if not kind:
        print(__doc__)
        return 1
    key = args[0]
    if cmd == "accept":
        lib[kind][key]["status"] = "accepted"
    elif cmd == "rename" and len(args) == 2:
        lib[kind][key]["name"] = args[1]
    elif cmd == "merge" and len(args) == 2 and args[1] in lib[kind] and args[1] != key:
        if kind == "primitives":
            for case in lib["cases"].values():
                for finding in case["findings"]:
                    if finding["primitive"] == key:
                        _remember(lib, finding, key, args[1])
            for row in lib["corrections"]:
                row["right"] = args[1] if row["right"] == key else row["right"]
        _replace_in_cases(lib, kind, key, args[1])
        del lib[kind][key]
    else:
        print(__doc__)
        return 1
    save(lib, path)
    rerender(lib, path.resolve().parent.parent)
    print("done")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
