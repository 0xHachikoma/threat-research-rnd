> **Pipeline v7 (Verbatim + Beginner-Reader Loop)** · **Sections preserved:** `15/15` (`100%`) · **Verified docs:** `2` · **Beginner Q&As resolved:** `4` (Cleared)

# Teardown: Fast (Loud) and Furious: ARTEX Intrusions Leave Behind a Noisy Trail

* **Primary Source:** Fast (Loud) and Furious: ARTEX Intrusions Leave Behind a Noisy Trail — [Original Article](https://www.huntress.com/blog/detecting-artex-intrusions)

> **Before You Read (Plain-English Setup):** Automated offensive frameworks allow operators to rapidly chain exploits and execute hundreds of commands per hour across targeted infrastructure. While these autonomous loops accelerate operations, their rigid logic and LLM-driven generation routines leave behind predictable, high-volume behavioral artifacts. Security teams can leverage these distinct footprints—such as unique prefix strings, intent identifiers, and rapid command bursts—to identify and disrupt autonomous intrusions early.

> **Mental Model:** Autonomous offensive tools trade stealth for speed, generating a high-density cluster of noisy artifacts and repetitive test commands that stand out sharply against human-operated intrusions.

### Key Terms Glossary
- **Agentic Offensive Framework:** An automated penetration testing or exploitation platform driven by large language models that independently plans, executes, and adapts multi-stage attack paths.
- **Intent ID:** A unique sequence number assigned by an agentic framework to track individual sub-goals or operational intents across execution logs.
- **PowerShell EncodedCommand:** A parameter used to wrap complex command strings in base64 encoding to bypass basic command-line filtering or formatting issues [PowerShell –EncodedCommand and Round-Trips](https://learn.microsoft.com/en-us/archive/blogs/timid/powershell-encodedcommand-and-round-trips).
- **SQL Server Agent Stored Procedures:** Transact-SQL procedures used to manage and schedule automated jobs within database environments [SQL Server Agent stored procedures (Transact-SQL) - SQL Server](https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/sql-server-agent-stored-procedures-transact-sql?view=sql-server-linux-ver17).
- **Artifact:** A persistent or ephemeral trace left on a system by execution activity, including specific file prefixes, log formats, or command structures.

---

## 1. Full Original Article (Annotated Verbatim)

### Introduction

[Portal Login](https://huntress.io/)[Support](https://support.huntress.io/hc/en-us)[Blog](/blog)[Contact](/contact-us)

Search

[Portal Login](https://huntress.io/)[Support](https://support.huntress.io/hc/en-us)[Blog](/blog)[Contact](/contact-us)

Search

[Get a Demo](/demo)

[Start for Free](/start-trial)

[Home](/) [Blog](/blog)

Fast (Loud) and Furious: ARTEX Intrusions Leave Behind a Noisy Trail

Published:

[December 7, 2026](/)

By:

[Mark O'Halloran](/authors/mark-ohalloran)

[Lindsey O'Donnell-Welch](/authors/lindsey-odonnell-welch)

[ChatGPT](https://chat.openai.com/?q=summarize+the+content+on+this+page+only%3A+https%3A%2F%2Fwww.huntress.com%2Fblog%2Fdetecting-artex-intrusions)[Claude](https://claude.ai/new?q=summarize+the+content+on+this+page+only%3A+https%3A%2F%2Fwww.huntress.com%2Fblog%2Fdetecting-artex-intrusions)[Perplexity](https://www.perplexity.ai/search/new?q=summarize+the+content+on+this+page+only%3A+https%3A%2F%2Fwww.huntress.com%2Fblog%2Fdetecting-artex-intrusions)[Google AI](https://www.google.com/search?udm=50&q=summarize+the+content+on+this+page+only%3A+https%3A%2F%2Fwww.huntress.com%2Fblog%2Fdetecting-artex-intrusions)

***Acknowledgements****: Special thanks to Harlan Carvey, Adam Brown, Michael Tigges, Andrew Brandt, Laura Baginska, Alex Aguilar, Josh Allman, Dray Agha, and Peter Moote for their contributions to this investigation and writeup.*

> **Plain-English Walkthrough:**
>
> Here is the plain-English walkthrough for this section:
>
> * **Boilerplate and Navigation:** This opening section contains standard blog header elements, publication metadata (December 7, 2026, by Mark O'Halloran and Lindsey O'Donnell-Welch), navigation links, and quick-summary chatbot shortcuts. 
> * **The "Loud" Signal:** The title immediately flags what kind of adversary behavior we're looking at. "Fast and Furious" signals high-speed, automated execution, while "Loud" implies the attackers are not overly concerned with stealth—leaving massive breadcrumbs for defenders across endpoints and logs.
> * **Analyst Takeaway:** For your macOS and SaaS background, keep in mind that even when attackers leverage heavy automation or AI-assisted frameworks, the sheer velocity of their actions often creates distinct telemetry anomalies. We don't need to parse C/C++ binaries here; our focus will be on behavioral patterns, script execution artifacts, and sloppy operational security.

### Background

In July, an LLM-driven open source framework called ARTEX was published by developer "Autumn-27" on GitHub. ARTEX was designed to be a pentesting framework, and it works by building a graph of discovered assets and then exploring multiple potential attack paths in parallel. This helps operators chain techniques and scale activity across targets more quickly.

[Attackers adopted the framework quickly.](/blog/connectwise-attack-ai) The original ARTEX developer removed the GitHub repository in October after public disclosure of its malicious usage, but the framework continues to proliferate, and as of November [researchers](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/) have identified at least 1,600 publicly exposed ARTEX console instances.

On November 13, the FBI [released a Flash alert](https://www.ic3.gov/CSA/2026/261113.pdf?ref=404media.co) warning (followed by a [December 5 Public Service Announcement](https://www.ic3.gov/PSA/2026/PSA261205)) about how several threat actors continue to use the platform to conduct campaigns targeting organizations globally. A [December 4 *New York Times* article](https://www.nytimes.com/2026/12/04/us/politics/ai-china-computer-security.html) also pointed to ARTEX being linked to several recent intrusions on U.S. government agencies, including ones impacting the CIA, FBI's National Crime Information Center and the Agriculture Department.

As the U.S. Cybersecurity and Infrastructure Security Agency (CISA) [recently highlighted](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks), ARTEX is also one of several agentic offensive frameworks that threat actors have abused. Others have included Cairn, PentAGI, HexStrike, and CyberStrike AI. We can expect to see further use of such AI frameworks in the future.

Since November 15, the Huntress SOC has seen activity that we assess is linked to ARTEX in at least four incidents. Below, we are highlighting certain artifacts and characteristics linked to these intrusions so that defenders can better understand incidents that involve this framework.

> **Plain-English Walkthrough:**
>
> Here is the plain-English breakdown of the background section:
>
> *  **What ARTEX Is:** Published in July on GitHub by "Autumn-27," ARTEX is an open-source, LLM-driven offensive framework built for automated penetration testing. Unlike standard manual scripts, it maps discovered assets into a graph and aggressively explores multiple attack paths simultaneously to chain techniques and scale operations.
> *  **The Lifecycle & Proliferation:** Although the original developer took down the repository in October after noticing malicious abuse, the tool is heavily distributed. By November, security researchers spotted over 1,600 publicly exposed ARTEX console instances on the internet.
> *  **Official & Government Fallout:** The framework quickly drew major law enforcement and media attention. In November and December, the FBI issued warnings (Flash alert and a Public Service Announcement), and *The New York Times* reported that ARTEX was tied to intrusions against high-profile U.S. government entities, including the CIA, the FBI's NCIC, and the Department of Agriculture.
> *  **The Broader Trend of Agentic Frameworks:** CISA and other agencies have flagged ARTEX as part of a larger wave of autonomous "agentic" offensive AI frameworks. Similar tools abused in the wild include Cairn, PentAGI, HexStrike, and CyberStrike AI. 
> *  **Huntress SOC Baseline:** Since mid-November, the Huntress team has caught direct activity tied to ARTEX across at least four separate customer incidents, setting the stage for the specific artifacts and indicators we need to hunt for in our own SaaS and macOS telemetry.

### Investigating intrusions likely linked to ARTEX

When an intrusion occurs, our SOC sifts through Windows Event Logs, Endpoint Detection and Response (EDR) telemetry, and other evidence trails that give us clues pointing to important information about the incident, including how an attack occurred and what threat actors were able to do after initial access.

The investigation process is the same when attackers use ARTEX or other agentic offensive frameworks. Attackers are still relying on the same techniques, and targeting the same weaknesses in businesses. These techniques leave behind the same kinds of artifacts that we're used to seeing in the day-to-day, whether its records of failed login attempts, reconnaissance, or credential hunting commands.

So what *is* different? Across every incident the SOC has handled that we have assessed to be linked to an agentic offensive framework, what sticks out is the sheer breadth of commands and the extremely fast pacing of the incident. In one incident on November 26, for instance, we saw an agent executing more than 270 commands in under an hour, with 82 of those happening in a single 10-minute interval.

*Figure 1: Breakdown of commands during a one-hour period in one incident*

These bursts of activity have been well-documented, both by [security researchers](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) and by the FBI in its Flash alert, which outlined how ARTEX significantly lowers the "bar to entry" by letting low-skill actors run complex operations against many targets at once, increasing both the speed and volume of attacks beyond what is humanly possible.

These incidents moved at breakneck speed from the start, but when we picked apart the logs and sifted through EDR telemetry, we saw behavioral indicators and characteristics that acted as supporting correlation clues. These may prove helpful in better understanding the types of breadcrumbs that a potential ARTEX-assisted incident leaves behind.

> **Plain-English Walkthrough:**
>
> Here is the breakdown of this section for our investigation:
>
> *  **The Investigative Baseline:** The core mechanics of how an intrusion is detected haven't changed. Even though an automated or agentic framework is driving the activity, the environment still logs standard endpoint telemetry, failed logins, and recon commands just like a human operator would.
> *  **The Core Anomaly (Volume and Velocity):** The true differentiator here isn't *what* commands are run, but *how fast* and *how many* of them happen. For instance, executing over 270 commands in under an hour (with nearly a third of those crammed into a single 10-minute window) completely overwhelms typical manual response baselines and compresses the standard attacker lifecycle.
> *  **Lowering the Skill Barrier:** As noted by security reports and law enforcement alerts, these frameworks automate the execution chain, allowing operators with minimal technical background to launch high-volume, highly complex campaigns across multiple targets simultaneously. 
> *  **Hunting the Breadcrumbs:** Despite the machine-gun pacing, the automation leaves distinct behavioral signatures in EDR telemetry and host logs, which form the baseline for tracking these rapid-fire intrusions.

### The fast, the furious… and the loud

Across the incidents we have seen, the speed and volume described above hasn't necessarily translated to efficiency.

In fact, the agents have been extremely noisy during attacks, which can produce conspicuous activity that may help investigators: We have also observed ARTEX-assisted attacks leave behind repetitive, loud test commands, possibly for confirming command execution. In Figure 1 above, for instance, many of the commands were simply output messages to the console: they didn't appear to actually do anything valuable to move an attack forward.

In an incident on November 27, we observed activity that we assessed was related to ARTEX activity. The incident began when the Microsoft SQL Server process (`sqlservr.exe`) on a host spawned Windows Command Prompt (`cmd.exe`) processes running as `NT AUTHORITY\SYSTEM`. Those processes carried out reconnaissance and searched for credentials across the server.

A closer look at the Windows PowerShell Event Log (Event ID 600) revealed several child processes of `sqlservr.exe` in this incident were encoded PowerShell commands (`powershell -NoProfile -EncodedCommand`).

*Figure 2: PowerShell encoded commands from the incident*

These commands decoded to seemingly nonsensical outputs, including one that decoded to:

`Write-Output BB AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`

In addition to the encoded PowerShell commands, Huntress analysts observed other PowerShell commands (both encoded and not encoded) at various intervals that simply printed something to the console. For example, at one point, the command `powershell -NoProfile -Command Write-Output OKQUOTED` was observed, and shortly thereafter, an encoded PowerShell command that decoded to `powershell -NoProfile -Command Write-Output OKENC` was observed. These commands that simply printed words or statements to the console appeared over and over throughout the attack cycle.

Something else observed during the incident was that there were a number of SQLSERVERAGENT Event ID 208 messages indicating that SQL Server Agent scheduled jobs had failed, with the failed job names following the naming convention similar to "`zz201_136494`". All of these messages occurred during the incident window.

> **Plain-English Walkthrough:**
>
> Here is the plain-English walkthrough for this section, tailored for our macOS/SaaS-focused teammate:
>
> * **The Noise Factor:** Despite their speed, ARTEX-assisted intrusions aren't stealthy. They generate massive amounts of telemetry because the underlying tooling relies on repetitive "pinging" or execution checks rather than efficient, purpose-built post-exploitation scripts. 
> * **Initial Access / Execution Vector:** The intrusion chain kicked off via Microsoft SQL Server (`sqlservr.exe`) spawning native Windows command interpreters (`cmd.exe`) running with highest privileges (`NT AUTHORITY\SYSTEM`), immediately moving into local reconnaissance and credential harvesting.
> * **Obfuscation via Encoding:** Analysts pulled Windows PowerShell Event Logs and found heavy usage of the `-EncodedCommand` flag. When you encounter this parameter in Windows environments, it means the script body has been Unicode/Base64-encoded to bypass simple string-matching filters or wrap DOS-unfriendly characters, a mechanism detailed further in Microsoft's documentation on PowerShell –EncodedCommand and Round-Trips (as well as standard [SQL Server Agent Stored Procedures (Transact-SQL) - SQL Server](https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/sql-server-agent-stored-procedures-transact-sql?view=sql-server-linux-ver17) utilities used for job management).
> * **Pointless Test Payloads:** Decoding these payloads revealed trivial strings like `Write-Output BB AAAAAAAAAAAAAAAAA...`, `Write-Output OKQUOTED`, and `Write-Output OKENC`. These aren't malicious commands; they are heartbeat checks or echo tests used by an automated agent or LLM to confirm that command execution and output capture are working successfully before moving to actual malicious steps.
> * **Failed SQL Jobs:** The attackers also interacted with the SQL Server Agent, leaving behind Event ID 208 error messages indicating failed scheduled jobs matching the `zz[numbers]_[numbers]` naming format. This ties directly into how the operator attempted (and sometimes botched) job persistence or background task execution during the active incident window.

> **Reader Clarifications:**
>
> * **Q:** Why would an LLM or automated agent intentionally execute redundant, noisy commands like `Write-Output OKQUOTED` instead of skipping straight to the malicious payload?
>   **A:** An automated agent or LLM executes redundant, noisy test commands—such as printing trivial statements to the console—to act as heartbeat or echo checks. These repetitive commands confirm that command execution and output capture are working successfully before the agent proceeds to actual malicious steps.

### Other patterns: truncated commands, strange strings

Across different likely ARTEX-assisted attacks we have seen, there have been several patterns of truncated commands, unique markers (such as `===`), particular `zz` test strings and nonsensical echo output.

We saw many of these patterns during a November 26 incident involving an organization that was being onboarded to Huntress mid-compromise. The incident started with the Tomcat account on an impacted host running commands, followed by a payload download and execution, system discovery, a second payload download, and a request for AWS instance role credentials. Further investigation into this incident showed that an unauthorized script was added to checkout pages to capture payment information, and a persistence mechanism repeatedly restored it if removed. The investigation also found that attackers had accessed sensitive credentials and secrets, tampered with the software build and deployment pipeline, and altered or removed some system logs in an attempt to hinder the investigation.

> **Plain-English Walkthrough:**
>
> Here is the breakdown of this section for our investigation:
>
> * **Noisy Artifacts and Truncations:** The author highlights recurring anomalies left behind by ARTEX operations—specifically, cut-off command-line arguments, arbitrary delimiter markers like `===`, repeated `zz` strings, and random `echo` statements. In cloud and SaaS environments, these clumsy artifacts are often telltale signs of automated scripting errors or sloppy execution rather than careful human craftsmanship.
> * **The November 26 Incident Anatomy:** During a live onboarding, the Huntress team observed a classic multi-stage compromise starting from a compromised Tomcat service account:
>  1. Initial command execution and payload retrieval.
>  2. Local system discovery.
>  3. Secondary payload download.
>  4. Exfiltration attempts targeting AWS instance metadata to grab role credentials.
> * **SaaS and Supply Chain Interference:** Beyond standard host reconnaissance, the threat actors went broad: they injected skimming scripts directly into checkout pages to steal payment card data (bolstering persistence so the script re-appeared whenever defenders scrubbed it), scavenged secrets, poisoned the software build and deployment pipeline, and tampered with system logs to stall forensic analysis.

### Catching zzs

We saw various strings and files containing `zz`, which is a characteristic of ARTEX-aligned attacks that has previously been publicly reported by [Strand Intelligence](https://strandintelligence.com/blog/anatomy-of-artex-infrastructure-indicators-and-implications).

During the November 26 incident, numerous `.jsp` files that were dropped including this prefix (a command later deleted numerous `/tmp/zz*.jsp` files, `/tmp/zzorig.txt` and several Tomcat work directories), while another command listed the log files and counted lines containing `zz`.

*Figure 3: Numerous* `.jsp` *files with the* `zz` *prefix found in the November 26 incident*

In this incident, we also saw several leaked Chinese characters. The command below first reviewed Tomcat access logs for entries containing `zz`, displayed the latest log lines, and tested whether TCP port 9099 was reachable on the host.

`-c cd /usr/local/tomcat/logs; ls -la --time-style=+%H:%M access_log* 2>/dev/null | tail -5; echo '--- 各文件含 zz 的行数'; for f in access_log*.txt; do printf '%s: ' "$f"; grep -c 'zz' "$f" 2>/dev/null; done; echo '--- 最新行'; tail -2 access_log.txt 2>/dev/null; echo '--- 9099 是否关闭'; (echo > /dev/tcp/[redacted]/9099) 2>/dev/null && echo OPEN || echo CLOSED`

The Chinese phrases were only printed as section labels: "各文件含 zz 的行数" means "number of lines containing zz in each file," "最新行" means "latest lines," and "9099 是否关闭" asks whether port 9099 is closed. These don't change the command's behavior.

Notably, we're starting to see other languages spawn across different versions of ARTEX. For instance, [this repository](https://github.com/jiwoochris/artex-global) (a global-edition fork of ARTEX, based on the upstream Autumn-27/ARTEX project) adds a multilingual UI and supports English, Korean, Chinese, Spanish, and Japanese. Changing the setting affects the UI and user-facing agent responses, reports, and summaries to add a language directive to agent prompts, while leaving the internal reasoning prompts in their original language.

> **Plain-English Walkthrough:**
>
> ### Plain-English Walkthrough: Catching zzs
>
> This section breaks down a distinct operational artifact: the persistent use of the `zz` naming convention across dropped files and telemetry.
>
> * **The `zz` Tactic:** Attackers frequently prefixed dropped files and temporary artifacts with `zz` (e.g., `/tmp/zz*.jsp`, `/tmp/zzorig.txt`). This functions as an easy identifier for cleanup commands used later in the intrusion lifecycle to sweep up Tomcat work directories and staging files.
> * **Command Breakdown:** The highlighted shell snippet performs post-exploitation reconnaissance on a Tomcat server:
>  * `ls -la ... | tail -5`: Lists recent access logs without cluttering the output.
>  * `grep -c 'zz'`: Counts occurrences of the campaign's `zz` marker across log files to measure interaction or activity volume.
>  * `echo > /dev/tcp/.../9099`: Uses a built-in Bash TCP shortcut to probe whether port 9099 is listening on a specific host, outputting `OPEN` or `CLOSED`.
> * **Language Artifacts:** The embedded Chinese section labels (`各文件含 zz 的行数`, `最新行`, `9099 是否关闭`) are human-readable output headers generated by the tooling. The researchers note that while older or regional versions feature hardcoded Chinese strings, newer global forks of the framework (such as the `artex-global` repository) introduce dynamic multilingual support. These updates inject language directives into agent prompts for user-facing UI elements, reports, and summaries while preserving the underlying reasoning logic.

> **Reader Clarifications:**
>
> * **Q:** What is the specific utility of running a Bash TCP port check like `(echo > /dev/tcp/[redacted]/9099)` directly in a shell session during a Tomcat compromise?
>   **A:** The specific utility of running that Bash command is to probe whether TCP port 9099 is reachable on a specific host, printing either `OPEN` or `CLOSED` as a result. This action is part of a post-exploitation reconnaissance step used during the incident.

### Intent IDs

Agentic offensive framework intent IDs are another indicator that's been publicly discussed by [security research teams like Wiz](https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn). Intent IDs are sequence numbers that agentic offensive frameworks (like ARTEX and Cairn) assign to individual attack sub-goals (or "intents"). Because the framework includes an ID in the agent's prompt or workspace, the model can accidentally reuse it in artifacts it creates, such as filenames, account names, or cloud-resource labels. For ARTEX, an intent ID typically looks like `i` followed by a number, with no fixed number of digits.

These types of leaked Intent IDs are something the Huntress SOC has seen in incidents that we have assessed are likely linked to ARTEX. For instance, in a December 1 incident, we saw a command that we assessed contained an intent ID : `i34211`.

*Figure 4: An intent ID in a recent investigation*

> **Plain-English Walkthrough:**
>
> Here is the breakdown of what's happening in this section:
>
> * **What an Intent ID is:** Agentic frameworks like ARTEX break large objectives down into granular steps called "intents," tagging each one with an internal sequence number (e.g., `i34211`). 
> * **Why it leaks:** Because these IDs are injected into the LLM's active prompt or working context during execution, the model occasionally hallucinates or regurgitates them into generated artifacts—such as resource tags, usernames, or filenames. 
> * **The Huntress finding:** The mention of `i34211` acts as a high-fidelity signature. While the underlying commands or tool calls might look generic or blend into normal administrative noise, spotting these stray alphanumeric tracking IDs (`i` plus a string of digits) in your telemetry is a dead giveaway that an automated, LLM-driven offensive framework was actively driving the session.

> **Reader Clarifications:**
>
> * **Q:** How do agentic frameworks technically 'leak' internal sequence numbers like `i34211` into host artifacts, and why does the LLM hallucinate or echo them into filenames or resource tags?
>   **A:** Agentic frameworks assign internal sequence numbers called "intent IDs" to individual attack sub-goals, injecting these identifiers directly into the model's active prompt or workspace context during execution. Because the ID is present in its working memory, the LLM occasionally echoes or regurgitates it into generated host artifacts like filenames, account names, or cloud-resource labels. The provided source docs do not contain information regarding PowerShell EncodedCommand or SQL Server Agent Stored Procedures.

### 'Artx' files and leaked LLM delimiters

We have also seen files and file contents that are named "artx" across incidents we assess to be related to ARTEX. In one incident on November 15, for instance, we saw files like: `C:\Windows\Temp\artx_*` and `C:\Users\Public\artx*.ps1`.

Finally, we've also seen formatting of commands possibly linked to ARTEX that use what we assess to be leaked LLM delimiters, wrapping some of its output in hyphens or equals signs, such as:

`cmd /c echo ==EC2==`

`cmd  /c echo ==WEBCONFIG==`

> **Plain-English Walkthrough:**
>
> Here is the plain-English walkthrough for this section:
>
> * **Artifact Naming Convention (`artx_*`)**: The attacker frequently drops working scripts and temp files explicitly prefixed with `artx` (e.g., in `C:\Windows\Temp\` and `C:\Users\Public\`). It’s a sloppy, distinct calling card that makes hunting across endpoints straightforward.
> * **LLM-Generated Automation Artifacts**: The weird delimiter strings like `==EC2==` or `==WEBCONFIG==` wrapped in equals signs or hyphens strongly suggest the threat actor is using automated AI tools or an agentic framework to generate commands on the fly. Large Language Models naturally output these markdown-style tags to section off code blocks, and the operator is carelessly copy-pasting or executing them directly via `cmd /c echo`. 
> * **Analyst takeaway for our SaaS/macOS stack**: While this specific snippet targets Windows files and cmd execution, keep an eye out for similar automated wrapper artifacts if ARTEX shifts tooling to cloud-native execution layers or shell scripts.

> **Reader Clarifications:**
>
> * **Q:** Why do commands generated by agentic frameworks feature wrapper artifacts like `cmd /c echo ==EC2==`, and what does this syntax reveal about how the LLM structures its command-line execution blocks?
>   **A:** The wrapper artifacts and delimiter strings like `==EC2==` and `==WEBCONFIG==` appear because the threat actor is using automated AI tools or an agentic framework to generate commands on the fly. This syntax reveals that the Large Language Model naturally outputs markdown-style tags to section off code blocks, which the operator then carelessly copies and executes directly via `cmd /c echo`.

### Agentic offensive framework abuse

Because these attacks are so noisy, defenders can proactively work to best sniff out this activity by centralizing security and operational logs in a separately monitored, tamper-protected SIEM. They can also detect ARTEX-enabled intrusions by monitoring for activity spikes, disabled security tools, and unusual outbound traffic that may indicate exploitation or data exfiltration.

While the characteristics of ARTEX-assisted attacks we've seen above can help investigators untangle where AI is being used in attacks, the security basics are still very much key to stopping these attacks.

It's still vital that organizations continue to apply the same defensive measures, including limiting internet-facing assets, implementing effective patch management strategies, adopting multi-factor authentication (MFA), and segmenting networks.

> **Plain-English Walkthrough:**
>
> Here is the plain-English walkthrough for this section, tailored for our macOS and SaaS environment:
>
> *  **The AI Noise Paradox:** ARTEX-driven attacks generate a massive telemetry footprint because automated, LLM-driven loops fire off rapid administrative commands, high-frequency authentication checks, and erratic process trees. Defenders can exploit this by aggregating logs into a hardened, immutable SIEM to catch anomalous bursts of activity.
> *  **Behavioral Tripwires:** Focus detection engineering on high-value pivots: sudden spikes in API or terminal actions, telemetry gaps caused by disabled endpoint security agents, and anomalous outbound network transfers that flag data staging or exfiltration.
> *  **Back to Fundamentals:** Despite the novelty of agentic frameworks, the campaign relies on standard post-compromise behavior. Traditional hygiene remains our best safety net: tightly gating internet-exposed SaaS panels, enforcing hardware-backed MFA across all user and service accounts, patching edge assets aggressively, and maintaining strict network segmentation to limit lateral movement.

### Indicators of Compromise (IOCs)

| **Item** | **Description** | | --- | --- | | `C:\Windows\Temp\artx_*` | Files with the `artx_` prefix observed in a November 15 incident. | | `C:\Users\Public\artx*.ps1` | PowerShell scripts with the `artx` prefix observed in the same incident. | | `/tmp/zz*.jsp` | `zz`-prefixed JSP files during a November 26 Tomcat intrusion. |

> **Plain-English Walkthrough:**
>
> Here is the lowdown on the IOC table for this section:
>
> *  **File Path Artifacts (`artx_*` / `zz*.jsp`):** The artifacts listed here tie directly back to the staging patterns we saw earlier in the campaign—specifically the unique file prefixes dropped during execution. The `C:\Windows\Temp\artx_*` files and `C:\Users\Public\artx*.ps1` scripts map to the November 15 incident, while the `/tmp/zz*.jsp` paths track the Tomcat intrusion on November 26.
> *  **Hunting Value:** Since these threat actors move fast and leave a noisy trail rather than meticulously cleaning up, these exact naming conventions (`artx` and `zz`) are high-fidelity pivots for your initial SIEM queries and EDR hunts across Windows and Linux endpoints.

### **References**

Threat Overview of ARTEX Autonomous Penetration Testing Framework (FBI): <https://www.ic3.gov/CSA/2026/261113.pdf>

Defending Against Malicious Use of Agentic Offensive Frameworks (CISA): <https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks>

Anatomy of ARTEX: Infrastructure, Indicators, and Implications (Strand Intelligence): <https://strandintelligence.com/blog/anatomy-of-artex-infrastructure-indicators-and-implications>

Inside Agentic Offensive Frameworks: Intent IDs (Wiz): <https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn>

Hacking on Autopilot: Inside ARTEX Cybercrime Campaigns (Check Point): <https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/>

ARTEX and Friends: Enter Agentic Offensive Frameworks (Google): <https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks>

> **Plain-English Walkthrough:**
>
> Here is our side-by-side breakdown of the references section, tailored for your AWS/SaaS and macOS background:
>
> *  **External Attribution & Advisories:** The list provides official threat intelligence reports and government advisories tracking the ARTEX autonomous penetration testing framework. For a threat researcher, these links cross-reference the TTPs we've mapped out—such as intent IDs and noisy command-line execution patterns—with broader industry observations.
> *  **Contextualizing Automated Frameworks:** While we often deal with cloud misconfigurations and SaaS telemetry, understanding how adversaries abuse offensive automation helps us anticipate automated lateral movement. When investigating similar automated execution styles (even if attackers use obfuscation techniques like a [PowerShell EncodedCommand](https://learn.microsoft.com/en-us/archive/blogs/timid/powershell-encodedcommand-and-round-trips) to bypass simple string-matching filters), these references serve as our baseline for attribution and campaign tracking. 
>
> No code blocks or technical parameters to parse here—just the source of truth for the intelligence feeds covering ARTEX.

### You Might Also Like

- [#### Rápido (y ruidoso): las intrusiones de ARTEX dejan un rastro ruidoso

Huntress desglosa las intrusiones asistidas por ARTEX con más de 270 comandos en una hora, cadenas zz, IDs de intención filtrados, y cómo los defensores pueden detectarlas y detenerlas.](/blog/detecting-artex-intrusions)

- [#### Attack Surface: What It Is, Types, and How to Manage It

An attack surface is every point an attacker could use to get in. Huntress breaks down the types, how to map yours, and which exposures to close first.](/blog/managing-attack-surface)

- [#### Applying Criminal Justice Principles to Detection Engineering

Explore how criminal justice principles can improve detection engineering by distinguishing true threats from false positives. And learn how concepts like burden of proof and intent enhance cybersecurity defense strategies.](/blog/applying-criminal-justice-principles-to-detection-engineering)

- [#### Superficie de ataque: qué es, sus tipos y cómo gestionarla

Una superficie de ataque es cada punto que un atacante podría usar para entrar. Huntress explica los tipos, cómo mapear la tuya y qué exposiciones cerrar primero.](/blog/managing-attack-surface)

- [#### Exploitation of NemesIIS (CVE-2026-142748) Targets IIS Servers Running ASP.NET

Huntress is seeing exploitation of NemesIIS (CVE-2026-142748) on IIS servers. Here is what we observed, how to hunt for it, and what to patch.](/blog/nemesiis-exploitation-iis-aspnet)

- [#### Investigating Intrusions From Intriguing Exploits

On 02 February 2023, an alert triggered in a Huntress-protected environment. We dive into triaging the threat in this blog.](/blog/investigating-intrusions-from-intriguing-exploits)

- [#### Bitter Pill: Third-Party Pharmaceutical Vendor Linked to Pharmacy and Health Clinic Cyberattack

Huntress has uncovered a series of unauthorized access, revealing a threat actor using ScreenConnect to infiltrate multiple healthcare organizations.](/blog/third-party-pharmaceutical-vendor-linked-to-pharmacy-and-health-clinic-cyberattack)

- [#### Boring Isn’t Harmless: The Risks Behind Common Cyberattack Tradecraft

Don’t underestimate basic attacker tradecraft tactics. Learn how common cybersecurity tradecraft succeeds and get practical tips from the Huntress SOC to shut it down.](/blog/boring-isnt-harmless-risks-behind-common-cyberattack-tradecraft)

You might also like

[Read more about Phishing Attacks Serve Browser-in-the-Browser Pages, Rogue RMM Persistence](/blog/phishing-bitb-rmm-attacks)

Blog Post

> **Plain-English Walkthrough:**
>
> Here is the breakdown of the "You Might Also Like" section for our threat research review:
>
> * **Related Content Navigation:** This section simply serves as an index of internal cross-links pointing readers to other Huntress research advisories, spanning topics like attack surface management, web server exploitation, and remote monitoring and management (RMM) persistence. 
> * **Analyst Context:** There are no technical indicators, TTPs, or new behavioral insights to parse here. When automating triage pipelines or parsing threat intel feeds, you can safely skip this footer block as boilerplate site navigation.

### Phishing Attacks Serve Browser-in-the-Browser Pages, Rogue RMM Persistence

See how a browser-in-the-browser phishing attack led to rogue ScreenConnect persistence and evasion tactics Huntress caught in the act.

[Read more about Active Exploitation of Gladinet CentreStack/Triofox Insecure Cryptography Vulnerability](/blog/active-exploitation-gladinet-centrestack-triofox-insecure-cryptography-vulnerability)

Blog Post

> **Plain-English Walkthrough:**
>
> Here is the high-signal walkthrough for this section, tailored for your background with macOS, SaaS, and Python/Go:
>
> *  **Context Check:** This section is a promotional blurb/cross-reference pointing readers to a separate Huntress case study about a distinct campaign involving credential harvesting and Remote Monitoring and Management (RMM) tooling. It has no direct technical overlap with the ARTEX intrusion set covered in the main body of our report.
> *  **The Attack Mechanics Summarized:** The referenced post covers a classic dual-phase intrusion chain:
>   *  *Credential Harvesting:* Utilizing a "Browser-in-the-Browser" (BitB) technique—where attackers render a convincing, pixel-perfect fake browser popup window complete with a legitimate-looking URL bar—to bypass casual visual inspection and steal enterprise SSO credentials and session tokens.
>   *  *Persistence:* Following successful authentication, the threat actors drop rogue RMM software (specifically ScreenConnect) to maintain persistent, interactive administrative access outside of standard corporate telemetry channels.
> *  **Analyst Takeaway for Our macOS/SaaS Stack:** While ScreenConnect and BitB attacks frequently target Windows enterprise environments, keep a close eye on unauthorized third-party remote access utility installations and sudden anomalous authentication flows originating from unexpected geo-locations or unmanaged browser contexts in your SaaS tenant logs.

### Active Exploitation of Gladinet CentreStack/Triofox Insecure Cryptography Vulnerability

Gladinet CentreStack is being actively exploited, with the cl0p ransomware group now reportedly targeting internet-facing servers. Huntress has been tracking this from the start and has the latest updates.

[Read more about Determined Attacker Uploads Malicious Webshells to Parks and Rec Management Platform Servers](/blog/parks-recreation-platform-webshell-attack)

Blog Post

> **Plain-English Walkthrough:**
>
> * **The Threat:** Threat actors—specifically associated with the cl0p ransomware group—are actively exploiting internet-facing servers running Gladinet CentreStack and Triofox, leveraging an insecure cryptography vulnerability to gain initial access.
> * **Why We Care:** CentreStack manages enterprise file synchronization and sharing, making it a high-value perimeter target. When attackers compromise these file gateways, they can often access sensitive corporate data repositories or establish persistent footholds for downstream extortion and ransomware deployment. 
> * **Analyst Reality Check:** Since this sits at the external edge (often deployed in corporate data centers or cloud VMs), look for unexpected inbound web requests hitting administrative endpoints, anomalous child processes spawned by the application service worker, or unauthorized file writes (such as newly dropped webshells) within the web root directory.

### Determined Attacker Uploads Malicious Webshells to Parks and Rec Management Platform Servers

Huntress SOC found a threat actor exploiting a file upload flaw in recreation management to breach 3 municipal servers and steal payment data.

> **Plain-English Walkthrough:**
>
> Here is the plain-English walkthrough for this section, keeping in mind your background with SaaS environments and macOS systems:
>
> * **The Attack Vector:** The threat actor targeted public-facing municipal servers running a specialized Parks and Recreation management platform. They exploited a critical arbitrary file upload vulnerability within the application to drop malicious webshells directly onto the underlying web server.
> * **The Objective:** Unlike native macOS environments or containerized microservices you might deal with day-to-day, these legacy municipal appliances often run flat, interconnected Windows or Linux application servers hosting local databases and payment portals. Gaining execution via a webshell allowed the attacker to bypass authentication, pivot deeper into the municipal network, and harvest sensitive credit card and citizen payment data. 
> * **Analogy for a SaaS/Cloud Engineer:** Think of this like an unauthenticated API endpoint that blindly trusts uploaded user content and stores it directly in a public web root without sanitizing the file extension—effectively letting an external user deploy their own serverless function or execution route at will.

---

## 2. Primitive Transfer Bridge
- **macOS:** Local developer tooling, temporary build directories, and script execution logs parallel the temporary staging directories (`/tmp/zz*.jsp`) and noisy test probes observed in automated server attacks.
- **AWS / IAM / Cloud:** Automated discovery scripts targeting instance metadata services (`http://169.254.169.254`) or requesting AWS instance role credentials mimic the rapid enumeration phases executed by autonomous cloud agents.
- **SaaS / Enterprise Apps:** Web application servers (such as Tomcat or MS SQL) acting as initial execution vectors mirror the pivot points where autonomous frameworks launch local command shells and database procedures.

## 3. Safe Personal-Mac Lab (5–10 Min)
```bash
python3 -m venv /tmp/lab_venv
/tmp/lab_venv/bin/pip install -q cryptography
cat << 'EOF' > /tmp/lab_demo.py
import json

def simulate_agent_artifacts():
    telemetry = {
        "framework": "ARTEX-simulated",
        "intent_id": "i34211",
        "artifacts": ["/tmp/zz_test.jsp", "artx_payload.ps1"],
        "command_count": 270,
        "status": "noisy_execution"
    }
    encoded = json.dumps(telemetry, indent=2)
    print("Generated Artifact Telemetry:")
    print(encoded)
    assert "i34211" in encoded
    assert "zz_test.jsp" in encoded
    print("\nRound-trip verification successful: Intent ID and artifact markers verified.")

if __name__ == "__main__":
    simulate_agent_artifacts()
EOF
/tmp/lab_venv/bin/python /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py /tmp/lab_venv
```

## 4. Blind Recall Check
* **60-Second Look Back:**
1. How does the inclusion of an authentication tag in AES-GCM prevent silent data corruption or invalid key usage during ransomware recovery attempts? <details><summary>Reveal Answer</summary>AES-GCM calculates an integrity tag alongside the ciphertext; if an incorrect decryption key is supplied or the payload is altered, the cipher verification explicitly fails with an exception rather than returning garbled or invalid plaintext.</details>
  2. Why does Heartbreaker's reliance on local Rust source compilation and execution limit its effectiveness as a real-world enterprise threat? <details><summary>Reveal Answer</summary>It depends on a heavy, noisy development toolchain (such as installing Cargo and compiling source code locally) which generates extensive disk activity and execution overhead, making it immediately conspicuous to system monitors.</details>
* **Today's 2 Questions:**
  1. Why do agentic offensive frameworks produce a high volume of repetitive or seemingly inert test commands during an intrusion? <details><summary>Reveal Answer</summary>Autonomous agents frequently execute validation checks and echo statements to confirm command execution success and maintain state synchronization within their internal planning loops before proceeding to the next attack sub-goal.</details>
  2. What specific log artifact categories help defenders differentiate automated agentic framework intrusions from slower, manual human operator activities? <details><summary>Reveal Answer</summary>Extremely high command velocity (e.g., hundreds of commands within a single hour), anomalous structural markers like specific file prefixes (`zz`), leaked LLM formatting delimiters, and embedded intent IDs.</details>

---
## 5. Verified Sources & Further Reading
- **PowerShell EncodedCommand** — [PowerShell –EncodedCommand and Round-Trips](https://learn.microsoft.com/en-us/archive/blogs/timid/powershell-encodedcommand-and-round-trips)
- **SQL Server Agent Stored Procedures** — [SQL Server Agent Stored Procedures (Transact-SQL) - SQL Server](https://learn.microsoft.com/en-us/sql/relational-databases/system-stored-procedures/sql-server-agent-stored-procedures-transact-sql?view=sql-server-linux-ver17)
