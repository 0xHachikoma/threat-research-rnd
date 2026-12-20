# Threat Research R&D Archive

Automated 5-station primary-source threat research teardown pipeline:
1. **Station 1 — RSS Fetcher:** Pulls recent articles from primary technical research feeds (skips `data/seen_urls.json`).
2. **Station 2 — Source Vetter (Pass 1):** Rejects CVE news recaps, advisories, and fluff; requires concrete technical artifacts.
3. **Station 3 — Draft Writer (Pass 2):** Writes a single-source 5-part teardown (Zero-Assumptions Context, Messy Middle, Wire-Level Dissection, Cross-Platform Bridge, Safe Personal-Mac Lab + cleanup, Blind Recall Check).
4. **Station 4 — Independent Reader & Critic (Pass 3):** Runs in a fresh context with **Tavily** open-web search for memorable supplemental/community explainers. Scores 1–10, forces 1 rewrite if `< 8/10`, and skips committing if it still fails.
5. **Station 5 — Direct Commit:** Saves the vetted `.md` teardown into `teardowns/`, updates `data/seen_urls.json`, and appends the link below.

## Teardown Index
<!-- TEARDOWN_INDEX -->
- **2026-12-20** — [Barracuda Networks is your new best friend (Barracuda Email Security Gateway Pre-Auth Remote Root RCE CVE-2026-116606 / CVE-2026-111560)](teardowns/2026-12-20-barracuda-networks-is-your-new-best-friend-barracuda-email-s.md) *(Critic Score: 10/10)*
- **2026-12-20** — [Pwned as intended: weaponizing documentation at scale](teardowns/2026-12-20-pwned-as-intended-weaponizing-documentation-at-scale.md) *(Critic Score: 10/10)*
- **2026-12-20** — [What damage can you do with response header injection?](teardowns/2026-12-20-what-damage-can-you-do-with-response-header-injection.md) *(Critic Score: 10/10)*
