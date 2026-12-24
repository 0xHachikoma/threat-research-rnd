# Valence

**Valence** is a personal threat-research knowledge engine that turns raw security writeups into durable, cross-linked mental models, verified prior art, and testable hypotheses.

Live reader: [threat-research-rnd.pages.dev](https://threat-research-rnd.pages.dev/) · Workflow runs: [GitHub Actions](https://github.com/0xHachikoma/threat-research-rnd/actions)

## Why It Exists

In chemistry, *valence* describes how small elements bond into larger structures. In security research, the same small set of primitives (fail-open checks, race conditions, missing namespace isolation, leaked signing keys, trusted CI abuse) keeps reappearing across web apps, cloud IAM, SaaS, containers, macOS, Windows, and AI/MCP systems.

Valence runs automatically twice a week (**Mon & Wed at 11:00 PM IST / 17:30 UTC**) so articles are ready for cold reading on Tuesday and Thursday:

1. Toggle **Notes: OFF** and read the original article cold to build your own theory.
2. Flip **Notes: ON** to compare your instincts against verified annotations, live-checked external research, and past primitive collisions.
3. Pick one open hypothesis per week to test with your own hands.

## Pipeline Architecture

```mermaid
flowchart LR
  A["RSS Feeds / Manual URL"] --> B["Stage 0: Readability + BS4 Verbatim Parser"]
  B --> C["Stage 0.5: Depth Gate"]
  C --> D["Stage 1: Authoritative Docs (Tavily)"]
  D --> E["Stage 1.5: Valence Dossier Scout"]
  E --> F["Cross-Time Memory (data/primitives_log.json)"]
  F --> G["Stages 2-6: Batched Notes, Gap Loop, Lab & Assembly"]
  G --> H["teardowns/*.md + web/index.html"]
  G --> F
```

## Model Routing (Free Tier Only)

Valence runs strictly on free-tier Gemini API models with zero paid billing required. `.github/workflows/rnd.yml` pins `GEMINI_MODEL: gemini-3.5-flash-lite` for fast, reliable runs with exponential backoff (`15s`, `30s`, `60s`, `90s`) and fails fast if daily quota is exhausted.

To change the active model later, edit `GEMINI_MODEL` inside `.github/workflows/rnd.yml`.

## Core Design Principles

- **Null-hypothesis first:** Every Stage 1.5 dossier block (`The Hidden Mechanic`, `Discovery Playbook`, `Cross-Domain Transfer`, `Past Valence Link`, `Limits & Counter-Evidence`, `Your Turn`) is optional and omitted when evidence is weak or irrelevant.
- **Fact vs. hunch separation:** Observed evidence and live-verified external sources are tagged `[Verified]` on headers only. Unbacked analyst-note claims carry `(general reasoning, verify)`.
- **Source labeling & verification:** External URLs are checked live (`HEAD` with `GET` fallback), tracking parameters are stripped, full pages are scanned for backlinks to the original article, and sources are labeled (`primary`, `independent`, or `rewrite`) so retellings are not treated as independent prior art.
- **Single numbered sources:** Original-article facts cite `[0]`, LLM-emitted source lists are stripped before counting citations, and one sequentially numbered `### Dossier Sources` list is appended.
- **Compounding memory:** Each accepted teardown appends one compact record to `data/primitives_log.json`, excluding the current article itself from `Past Valence Link`.

## Reader Features (`web/index.html`)

- **Themes:** `Dark`, `Light`, and `Sepia` (with automatic padding around inline screenshots so light diagrams stay readable in dark mode).
- **Cold-read toggle:** **Notes: ON/OFF** hides or shows annotations, dossier cards, glossary, and Q&As cleanly without stray dividers.
- **Structured presentation:** Bordered full-grid tables (`.table-wrap`), full-size inline `<figure>` frames with captions, teal `Reader Clarifications` cards (`.qa-note`), status-badged `Research Dossier` cards, and `Cmd+K` search.

## Repository Layout

- `.github/workflows/rnd.yml`: Scheduled Mon/Wed 23:00 IST runs and manual batch `workflow_dispatch` with per-article commits and failure checks.
- `scripts/run_teardown.py`: End-to-end verbatim parser, Tavily doc/research scouts, live HTTP & backlink verifier, batched annotator, and Markdown assembler.
- `data/seen_urls.json`: Processed URL registry.
- `data/primitives_log.json`: Compact cross-article primitive and anomaly memory.
- `teardowns/`: Generated Markdown teardowns.
- `web/index.html` & `functions/api/submit.js`: Minimal Cloudflare Pages reader (`DOMPurify` + `marked`) and passcode-gated manual URL submitter.

## Teardown Index

&lt;!-- TEARDOWN_INDEX --&gt;

- [ ] **2026-12-24** · [Escaping the Lean web editor's sandbox](https://www.google.com/search?q=teardowns%2F2026-12-24-escaping-the-lean-web-editor-s-sandbox.md) · Trail of Bits
- [ ] **2026-12-24** · [Iranian Espionage Campaign Uses Fake Atlantic Council and CBS News Sites](https://www.google.com/search?q=teardowns%2F2026-12-24-iranian-espionage-campaign-uses-fake-atlantic-co.md) · Iru
