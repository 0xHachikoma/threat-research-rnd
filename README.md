# Valence

**Valence** is a personal threat-research knowledge engine that turns hand-picked security writeups into durable, cross-linked mental models, verified prior art, and testable hypotheses.

Live reader: [threat-research-rnd.pages.dev](https://threat-research-rnd.pages.dev/) · Workflow runs: [GitHub Actions](https://github.com/0xHachikoma/threat-research-rnd/actions)

## How It Works

Valence is **manual-only**. Automated RSS polling, round-robin feeds, cron schedules, and citation-queue auto-discovery have been removed so only articles you explicitly submit enter the library.

1. Submit article URL(s) via the web reader or **Actions -> Automated Threat Research Teardown** (`workflow_dispatch`).
2. Toggle **Notes: OFF** and read the original article cold to build your own theory.
3. Flip **Notes: ON** to compare your instincts against verified annotations, live-checked external research, and past primitive collisions in **Orbitals**.
4. Cited references (`read_next` and dossier links) can be from any date to preserve useful historical context.

## Model Routing (Free Tier Only)

`.github/workflows/valence.yml` pins `GEMINI_MODEL: gemini-3.5-flash-lite` and falls back in order (`gemini-3.5-flash-lite` -> `gemini-3.8-flash` -> `gemini-4-hydrogen` -> `gemini-helium`) with exponential backoff (`15s`, `30s`, `60s`, `90s`), failing fast if daily quota is exhausted.

## Repository Layout

- `.github/workflows/valence.yml`: Manual `workflow_dispatch` teardown workflow (no cron schedule).
- `.github/workflows/curate.yml`: Library curation workflow.
- `scripts/run_batch.py`: Runs manual URL batches and commits/pushes changes.
- `scripts/run_teardown.py`: Verbatim parser, Tavily doc/research scouts, live HTTP verifier, annotator, and Markdown assembler.
- `scripts/safe_http.py`: SSRF-safe, DNS-pinned (multi-IP failover), size-capped HTTP helper.
- `scripts/library.py`: Structured `data/library.json` manager and Case Card renderer.
- `tests/test_valence.py`: Unit tests including loopback TLS/SNI verification.
- `data/library.json`, `data/seen_urls.json`, `data/primitives_log.json`: Knowledge base and registries.
- `teardowns/`: Generated Markdown teardowns.
- `web/index.html`, `web/styles.css`, `web/app.js`: Zero-build Cloudflare Pages reader.
- `functions/api/_auth.js`, `functions/api/submit.js`, `functions/api/curate.js`: Passcode-gated Cloudflare Pages Functions.

## Teardown Index

<!-- TEARDOWN_INDEX -->
- [ ] **2026-12-29** · [Lesser-Known Ways to Break OAuth Flows](teardowns/2026-12-29-lesser-known-ways-to-break-oauth-flows.md) · ~15 min · 0 docs
- [ ] **2026-12-29** · [pyxcp Supply Chain Compromise Uncovers Widespread Malware Distribution Across GitHub](teardowns/2026-12-29-pyxcp-supply-chain-compromise-uncovers-widesprea.md) · ~13 min · 0 docs
- [ ] **2026-12-29** · [Umber Finch 🐦](teardowns/2026-12-29-umber-finch.md) · ~9 min · 0 docs
