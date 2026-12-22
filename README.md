# Threat Research R&D Archive

Automated 5-station primary-source threat research teardown pipeline:
1. **Station 1 — RSS Fetcher:** Pulls recent articles from primary technical research feeds (skips `data/seen_urls.json`).
2. **Station 2 — Source Vetter (Pass 1):** Rejects CVE news recaps, advisories, and fluff; requires concrete technical artifacts.
3. **Station 3 — Draft Writer (Pass 2):** Writes a single-source 5-part teardown (Zero-Assumptions Context, Messy Middle, Wire-Level Dissection, Cross-Platform Bridge, Safe Personal-Mac Lab + cleanup, Blind Recall Check).
4. **Station 4 — Independent Reader & Critic (Pass 3):** Runs in a fresh context with **Tavily** open-web search for memorable supplemental/community explainers. Scores 1–10, forces 1 rewrite if `< 8/10`, and skips committing if it still fails.
5. **Station 5 — Direct Commit:** Saves the vetted `.md` teardown into `teardowns/`, updates `data/seen_urls.json`, and appends the link below.

## Teardown Index
<!-- TEARDOWN_INDEX -->
- [ ] **2026-12-22** — [Gemini Titanium: Frontier AI for Penetration Testing | Wiz Blog](teardowns/2026-12-22-gemini-titanium-frontier-ai-for-penetration-test.md) · ~6 min · 0 docs · 0 Q&As
- [ ] **2026-12-22** — [detecting-artex-intrusions](teardowns/2026-12-22-detecting-artex-intrusions.md) · ~8 min · 3 docs · 0 Q&As
- [2026-12-22] [Fast (Loud) and Furious: ARTEX Intrusions Leave Behind a Noisy Trail](teardowns/2026-12-22-fast-loud-and-furious-artex-intrusions-leave-beh.md) — v7 verbatim · 2 docs · 4 Q&As
- [ ] **2026-12-22** — [Heartbreaker 💔](teardowns/2026-12-22-heartbreaker.md) · ~8 min · `#ai-security` `#supply-chain` `#macos` *(Critic: 10/10)*
