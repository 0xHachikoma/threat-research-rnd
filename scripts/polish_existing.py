#!/usr/bin/env python3
"""Remove legacy Key Terms Glossary sections and optionally run Stage 7 editor polish on existing teardowns."""
import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEARDOWNS_DIR = ROOT / "teardowns"

_GLOSSARY_RE = re.compile(
    r"(?m)^#{2,3}\s+Key Terms Glossary\s*\n(?:(?!^#{1,3}\s).*\n?)*",
)


def strip_glossary_md(md: str) -> str:
    cleaned = _GLOSSARY_RE.sub("", md)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned


def main() -> int:
    parser = argparse.ArgumentParser(description="Clean glossary and run Stage 7 polish on existing teardowns/*.md")
    parser.add_argument("--no-llm", action="store_true", help="Only strip Key Terms Glossary deterministically (no Gemini API calls).")
    args = parser.parse_args()

    files = sorted(TEARDOWNS_DIR.glob("*.md"))
    if not files:
        print("No markdown files found in teardowns/.")
        return 0

    use_llm = not args.no_llm and bool(os.environ.get("GEMINI_API_KEY", "").strip())
    client = None
    rt = None
    if use_llm:
        sys.path.insert(0, str(ROOT / "scripts"))
        import run_teardown as rt_mod
        from google import genai
        from google.genai import types
        rt = rt_mod
        client = genai.Client(
            api_key=os.environ["GEMINI_API_KEY"].strip(),
            http_options=types.HttpOptions(timeout=120_000),
        )

    for path in files:
        orig = path.read_text(encoding="utf-8")
        updated = strip_glossary_md(orig)
        glossary_removed = updated != orig

        if use_llm and client is not None and rt is not None:
            print(f"[POLISH] {path.name} ...")
            allowed_urls = set(re.findall(r"https?://[^\s)\]>]+", updated))
            updated = rt.stage_7_editorial_polish(client, updated, allowed_urls)

        if updated != orig:
            path.write_text(updated, encoding="utf-8")
            tag = "glossary removed + polished" if (glossary_removed and use_llm) else ("polished" if use_llm else "glossary removed")
            print(f"[UPDATED] {path.name} ({tag})")
        else:
            print(f"[UNCHANGED] {path.name}")

    return 0


if __name__ == "__main__":
    sys.exit(main())