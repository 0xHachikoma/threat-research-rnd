# Threat Research R&D Archive

Automated 5-station primary-source threat research teardown pipeline:
1. **Station 1 — RSS Fetcher:** Pulls recent articles from primary technical research feeds (skips `data/seen_urls.json`).
2. **Station 2 — Source Vetter (Pass 1):** Rejects CVE news recaps, advisories, and fluff; requires concrete technical artifacts.
3. **Station 3 — Draft Writer (Pass 2):** Writes a single-source 5-part teardown (Zero-Assumptions Context, Messy Middle, Wire-Level Dissection, Cross-Platform Bridge, Safe Personal-Mac Lab + cleanup, Blind Recall Check).
4. **Station 4 — Independent Reader & Critic (Pass 3):** Runs in a fresh context with **Tavily** open-web search for memorable supplemental/community explainers. Scores 1–10, forces 1 rewrite if `< 8/10`, and skips committing if it still fails.
5. **Station 5 — Direct Commit:** Saves the vetted `.md` teardown into `teardowns/`, updates `data/seen_urls.json`, and appends the link below.

## Teardown Index
<!-- TEARDOWN_INDEX -->
- [ ] **2026-12-20** — [Heartbreaker 💔](teardowns/2026-12-20-heartbreaker.md) · ~7 min · `#ai-security` `#macos` `#windows-internals` *(Critic: 10/10)*
- **2026-12-20** — [Inside 90 days of attacks on AI infrastructure](teardowns/2026-12-20-inside-90-days-of-attacks-on-ai-infrastructure.md) *(Critic Score: 10/10)*
- **2026-12-20** — [Visual Studio Copilot and SSMS Remote Code Execution (CVE-2026-103572)](teardowns/2026-12-20-visual-studio-copilot-and-ssms-remote-code-execution-cve-202.md) *(Critic Score: 10/10)*
- **2026-12-20** — [VirtualBox Process Hardening on Windows 2026 Edition: What’s a Single Bit Between Friends?](teardowns/2026-12-20-virtualbox-process-hardening-on-windows-2026-edition-whats-a.md) *(Critic Score: 10/10)*
- **2026-12-20** — [Concurrency in the Linux IP stack using RSS and IP fragmentation](teardowns/2026-12-20-concurrency-in-the-linux-ip-stack-using-rss-and-ip-fragmenta.md) *(Critic Score: 10/10)*
