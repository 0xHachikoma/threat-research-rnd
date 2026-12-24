# Valence

**Valence** is a personal threat-research knowledge engine that turns raw security writeups into durable, cross-linked mental models, verified prior art, and testable hypotheses.

Live reader: [threat-research-rnd.pages.dev](https://threat-research-rnd.pages.dev/) · Workflow runs: [GitHub Actions](https://github.com/0xHachikoma/threat-research-rnd/actions)

## Why It Exists

In chemistry, *valence* describes how small elements bond into larger structures. In security research, the same small set of primitives (fail-open checks, race conditions, missing namespace isolation, leaked signing keys, trusted CI abuse) keeps reappearing across web apps, cloud IAM, SaaS, containers, macOS, and AI/MCP systems.

Valence runs automatically twice a week (**Mon & Wed at 11:00 PM IST / 17:30 UTC**) so articles are ready for cold reading on Tuesday and Thursday:

1. Toggle **Notes: OFF** and read the original article cold to build your own theory.
2. Flip **Notes: ON** to check your instincts against verified annotations, live-checked external research, and past primitive collisions.
3. Pick one open hypothesis per week to test with your own hands.

## Architecture

```mermaid
flowchart LR
  A["RSS Feeds / Manual URL"] --> B["Stage 0: Verbatim HTML Parser"]
  B --> C["Stage 0.5: Depth Gate"]
  C --> D["Stage 1: Authoritative Docs (Tavily)"]
  D --> E["Stage 1.5: Valence Scout (HTTP 200 Check + Counter-Evidence)"]
  E --> F["Cross-Time Memory (data/primitives_log.json)"]
  F --> G["Stages 2-6: Notes, Gap Loop, Lab & Assembly"]
  G --> H["teardowns/*.md + web/index.html"]
  G --> F
```

## Core Design Principles

- **Null-hypothesis first:** Every Stage 1.5 block is optional. If strong prior art, a cross-article collision, or a local lab does not genuinely apply (for example on a cloud roundup), it is omitted instead of padded with filler.
- **Fact vs. hunch separation:** Observed evidence and live-verified external sources are tagged `[Verified]`. Untested ideas and open questions are tagged `[Hypothesis]`.
- **Live link verification:** External research URLs returned by Tavily are checked live (`HEAD`, with `GET` fallback) to drop stale `404`/`410` links, and primary author blogs are preferred over cross-posts.
- **Compounding memory:** Each accepted teardown appends one compact record (`date`, `title`, `shape`, `primitive`, `discovery_method`, `anomaly`) to `data/primitives_log.json` so later runs can spot genuinely non-obvious cross-domain collisions.

## Evidence-First Research Note Spec

When documenting an original or undiscovered finding, use this 7-part structure:

1. **Abstract (3 lines max):** Target system, core invariant, and status (`Confirmed`, `Partially Verified`, or `Hypothesis`).
2. **Threat Model & Trust Boundary:** What the system claims to isolate, attacker starting position, and prerequisites.
3. **Methodology:** Exact steps used to discover the behavior (flags dumped, SDK diffs, response checks, queries).
4. **Observations & Evidence (`[Verified]`):** Raw proof only (commands, status codes, minimal code, config diffs, primary links).
5. **Root Cause / Primitive:** Vendor-neutral statement of the underlying mechanism plus any genuine link to `primitives_log.json`.
6. **Counter-Evidence & Limits:** What was not tested, what patch/config breaks the conclusion, and alternative explanations.
7. **Open Hypotheses & Next Test (`[Hypothesis]`):** Unproven questions ending with one falsifiable experiment.

## Repository Layout

- `.github/workflows/rnd.yml`: Scheduled Mon/Wed 23:00 IST runs and manual batch `workflow_dispatch` with rebase-retry push.
- `scripts/run_teardown.py`: End-to-end verbatim parser, Tavily doc/research scouts, live HTTP verifier, annotation loop, and Markdown assembler.
- `data/seen_urls.json`: Processed URL registry.
- `data/primitives_log.json`: Compact cross-article primitive and anomaly memory.
- `teardowns/`: Generated Markdown notes.
- `web/index.html` & `functions/api/submit.js`: Minimal Cloudflare Pages reader (`DOMPurify` + `marked`, **Notes: ON/OFF**, `Cmd+K` search, resume pill) and passcode-gated manual URL submitter.

## Teardown Index

<!-- TEARDOWN_INDEX -->
- [ ] **2026-12-24** · [Escaping the Lean web editor's sandbox](teardowns/2026-12-24-escaping-the-lean-web-editor-s-sandbox.md) · ~4 min · 0 docs · 2 Q&As
- [ ] **2026-12-24** · [ARTEX Detection Report](teardowns/2026-12-24-artex-detection-report.md) · ~113 min · 0 docs · 4 Q&As
- [ ] **2026-12-24** · [Iranian espionage campaign uses fake Atlantic Council and CBS News pages to stage macOS and Windows backdoors](teardowns/2026-12-24-iranian-espionage-campaign-uses-fake-atlantic-co.md) · ~23 min · 3 docs · 0 Q&As
- [ ] **2026-12-24** · [Visual Studio Copilot and SSMS Remote Code Execution (CVE-2026-103572)](teardowns/2026-12-24-visual-studio-copilot-and-ssms-remote-code-execu.md) · ~6 min · 0 docs · 2 Q&As
