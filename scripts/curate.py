#!/usr/bin/env python3
"""Apply curation decisions made on the page (run by .github/workflows/curate.yml)."""
import json
import os
import sys

import library


def gemini():
    """Only a new, self-written primitive needs Gemini, to tidy its wording."""
    if not os.environ.get("GEMINI_API_KEY"):
        return None
    try:
        from google import genai
        from google.genai import types
        import gemini_json

        client = genai.Client(
            api_key=os.environ["GEMINI_API_KEY"],
            http_options=types.HttpOptions(timeout=60_000),
        )
    except Exception as exc:
        print(f"[Curate] Gemini unavailable ({exc}); saving without a tidy-up.")
        return None
    return lambda prompt: gemini_json.ask_json(client, prompt)


def main() -> int:
    actions = json.loads(os.environ.get("ACTIONS") or "[]")
    lib = library.load()
    ask = gemini() if any(a.get("do") == "submit" and not a.get("into") for a in actions) else None
    applied = 0
    failed = 0
    for i, action in enumerate(actions, 1):
        what = action.get("do")
        try:
            print(f"[Curate] {i}/{len(actions)} {what}: {library.apply(lib, action, ask)}")
            applied += 1
        except ValueError as exc:
            failed += 1
            print(f"[Curate] {i}/{len(actions)} {what}: NOT APPLIED, {exc}")
    if applied:
        library.save(lib)
        library.rerender(lib, library.DEFAULT_LIBRARY.parent.parent)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
