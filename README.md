# Threat Research R&D Archive

Automated 5-station primary-source threat research teardown pipeline:
1. **Station 1 — RSS Fetcher:** Pulls recent articles from primary technical research feeds (skips `data/seen_urls.json`).
2. **Station 2 — Source Vetter (Pass 1):** Rejects CVE news recaps, advisories, and fluff; requires concrete technical artifacts.
3. **Station 3 — Draft Writer (Pass 2):** Writes a single-source 5-part teardown (Zero-Assumptions Context, Messy Middle, Wire-Level Dissection, Cross-Platform Bridge, Safe Personal-Mac Lab + cleanup, Blind Recall Check).
4. **Station 4 — Independent Reader & Critic (Pass 3):** Runs in a fresh context with **Tavily** open-web search for memorable supplemental/community explainers. Scores 1–10, forces 1 rewrite if `< 8/10`, and skips committing if it still fails.
5. **Station 5 — Direct Commit:** Saves the vetted `.md` teardown into `teardowns/`, updates `data/seen_urls.json`, and appends the link below.

## Teardown Index
<!-- TEARDOWN_INDEX -->
- [ ] **2026-12-23** · [Top AWS re:Invent Announcements for Security Teams in 2026](teardowns/2026-12-23-top-aws-re-invent-announcements-for-security-tea.md) · ~3 min · 4 docs · 4 Q&As
- [ ] **2026-12-23** · [Escaping the Lean web editor's sandbox](teardowns/2026-12-23-escaping-the-lean-web-editor-s-sandbox.md) · ~4 min · 2 docs · 1 Q&As
- [ ] **2026-12-23** · [Barracuda Networks is your new best friend (Barracuda Email Security Gateway Pre-Auth Remote Root RCE CVE-2026-116606 / CVE-2026-111560)](teardowns/2026-12-23-barracuda-networks-is-your-new-best-friend-barra.md) · ~7 min · 2 docs · 0 Q&As
- [ ] **2026-12-23** · [CrushFTP Exploit Leads to Data Exfiltration and INC Ransomware](teardowns/2026-12-23-crushftp-exploit-leads-to-data-exfiltration-and.md) · ~21 min · 2 docs · 2 Q&As
- [ ] **2026-12-23** · [PyMilvus Supply Chain Attack Targets Cloud and AI Developer Credentials](teardowns/2026-12-23-pymilvus-supply-chain-attack-targets-cloud-and-a.md) · ~5 min · 2 docs · 4 Q&As
- [ ] **2026-12-23** · [Unpatched critical vulnerabilities in orjson](teardowns/2026-12-23-unpatched-critical-vulnerabilities-in-orjson.md) · ~6 min · 1 docs · 1 Q&As
- [ ] **2026-12-23** · [NemesIIS Aftermath: Attacker Activity Seen Agentlessly](teardowns/2026-12-23-nemesiis-aftermath-attacker-activity-seen-agentl.md) · ~8 min · 2 docs · 2 Q&As
- [ ] **2026-12-23** · [Heartbreaker 💔](teardowns/2026-12-23-heartbreaker.md) · ~12 min · 4 docs · 1 Q&As
- [ ] **2026-12-23** — [Visual Studio Copilot and SSMS Remote Code Execution (CVE-2026-103572) ·  Embrace The Red](teardowns/2026-12-23-visual-studio-copilot-and-ssms-remote-code-execu.md) · ~6 min · 1 docs · 1 Q&As
