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
  A["RSS Feeds / Queued Citations / Manual URL"] --> B["Stage 0: Readability + BS4 Verbatim Parser"]
  B --> C["Stage 0.5: Depth Gate"]
  C --> D["Stage 1: Authoritative Docs (Tavily)"]
  D --> E["Stage 1.5: Valence Dossier Scout"]
  E --> F["Stage 2: Batched Section Notes"]
  F --> G["Stage 3: Cited Links, Case Card & Orbitals (scripts/library.py)"]
  G --> H["Stage 4-5: Context, Glossary & Assembly"]
  H --> I["teardowns/*.md + data/library.json + web/index.html"]
  G --> J["read_next Queue"]
  J --> A
```

## Model Routing (Free Tier Only)

Valence runs strictly on free-tier Gemini API models with zero paid billing required. Unless `GEMINI_MODEL` is explicitly set in `.github/workflows/valence.yml`, `scripts/run_teardown.py` automatically tries the fallback chain in order:

1. `gemini-3.5-flash-lite`

2. `gemini-3.8-flash`

3. `gemini-4-hydrogen`

4. `gemini-helium`

To change the active model later, edit (or remove) the `GEMINI_MODEL` line inside `.github/workflows/valence.yml`. You never need to delete the repository or redo Cloudflare Pages setup to switch models.

## Core Design Principles

* **Null-hypothesis first:** Every Stage 1.5 dossier block (`The Hidden Mechanic`, `Discovery Playbook`, `Cross-Domain Transfer`, `Past Valence Link`, `Limits & Counter-Evidence`, `Your Turn`) is optional and omitted when evidence is weak or forced.

* **Fact vs. hunch separation:** Observed evidence and live-verified external sources are tagged `[Verified]` on headers only. Untested ideas and open questions are tagged `[Hypothesis]`.

* **Live link & recap verification:** External URLs returned by Tavily (`search_depth="advanced"`) are checked live (`HEAD` with `GET` fallback) to drop `404`/`410` links, trailing URL punctuation is stripped, primary author blogs are preferred over cross-posts, and mirror/recap pages that heavily overlap the original article title are dropped.

* **Single numbered sources:** LLM-emitted `[Dossier Sources]` headings are stripped before appending one sequentially numbered `### Dossier Sources` list, and the reader syncs inline `[N]` citation pills by URL.

* **Quote-checked Orbitals & citation chaining:** Stage 3 (`scripts/library.py`) follows up to 5 cited technical links, extracts a `Case Card` (`findings`, root primitive, discovery moves, and verbatim quote-checked steps), updates `data/library.json`, and queues unread technical writeups (`read_next`) for future scheduled runs.

## Reader Features (`web/index.html`)

* **Themes:** `Dark`, `Light`, and `Sepia` (with consistent `Inter` and `JetBrains Mono` typography and padded inline figures).

* **Cold-read toggle:** **Notes: ON/OFF** hides or shows annotations, dossier cards, case cards, and glossary cleanly without stray dividers.

* **Orbitals & Déjà Vu:** Card Shelf view grouping findings by recurring root causes (*why it broke*) and discovery moves (*how it was found*), with cross-article `Déjà Vu` links and `New orbital` badges directly from `data/library.json`.

* **Unified Admin key:** Single key button in the top bar for submitting URLs, adding new primitives, and accepting, editing, or dismissing proposed Orbitals (dispatched via `/api/curate` and `curate.yml`).

* **Structured reading tools:** Bordered tables (`.table-wrap`), full-size inline `<figure>` frames with captions, status-badged `Research Dossier` cards, artifacts/pins drawers, and `Cmd+K` search.

## Repository Layout

* `.github/workflows/valence.yml`: Scheduled Mon/Wed 23:00 IST runs and manual batch `workflow_dispatch` with per-article commits and rebase-retry push.

* `.github/workflows/curate.yml`: Applies admin Orbitals decisions queued from the web reader.

* `scripts/run_teardown.py`: End-to-end verbatim parser, Tavily doc/research scouts, live HTTP & recap verifier, batched annotation loop, and Markdown assembler.

* `scripts/library.py`: Cited link follower, quote-verified `Case Card` builder, citation-chaining queue, and Orbitals curation CLI.

* `scripts/curate.py`: Runs queued UI curation actions against `data/library.json` and re-renders affected `Case Card` sections.

* `data/seen_urls.json`: Processed URL registry.

* `data/library.json`: Orbitals knowledge base (`primitives`, `moves`, `cases`, `corrections`).

* `teardowns/`: Generated Markdown teardowns.

* `web/index.html`, `functions/api/submit.js`, `functions/api/curate.js`: Cloudflare Pages reader (`DOMPurify` + `marked`), passcode-gated URL submitter, and curation API.

## Teardown Index

<!-- TEARDOWN_INDEX -->
- [ ] **2026-12-29** · [Uncharmed: Untangling Iran's APT42 Operations](teardowns/2026-12-29-uncharmed-untangling-iran-s-apt42-operations-goo.md) · ~23 min · 0 docs
- [ ] **2026-12-24** · [Iranian espionage campaign uses fake Atlantic Council and CBS News pages to stage macOS and Windows backdoors](teardowns/2026-12-24-iranian-espionage-campaign-uses-fake-atlantic-co.md) · ~23 min · 2 docs · 0 Q&As
- [ ] **2026-12-24** · [Escaping the Lean web editor's sandbox](teardowns/2026-12-24-escaping-the-lean-web-editor-s-sandbox.md) · ~4 min · 2 docs · 2 Q&As
