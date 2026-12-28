"""Minimal Gemini JSON helper so scripts/curate.py never imports run_teardown."""
import json
import os
import re
from typing import Any

from google import genai
from google.genai import types

DEFAULT_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"


def extract_json_payload(text: str) -> Any:
    raw = (text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw)
        raw = re.sub(r"\s*```$", "", raw)
    return json.loads(raw)


def ask_json(client: genai.Client, prompt: str, model: str = DEFAULT_MODEL) -> Any:
    for attempt in (1, 2):
        resp = client.models.generate_content(
            model=model,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.2,
            ),
        )
        try:
            out = extract_json_payload(resp.text or "")
            if isinstance(out, (dict, list)):
                return out
            raise ValueError("reply was not JSON")
        except ValueError:
            if attempt == 2:
                raise
    return {}
