> **Pipeline v7 (Verbatim + Beginner-Reader Loop)** · **Sections preserved:** `10/10` (`100%`) · **Verified docs:** `3` · **Beginner Q&As resolved:** `0` (Cleared)

# Teardown: detecting-artex-intrusions

* **Primary Source:** detecting-artex-intrusions — [Original Article](https://www.huntress.com/blog/detecting-artex-intrusions)

> **Before You Read (Plain-English Setup):** Security teams operate under the assumption that multi-step attacks require human pacing, deliberate reconnaissance, and bespoke command chaining. The rise of autonomous LLM-driven offensive frameworks like ARTEX shatters this baseline by executing hundreds of rapid, automated commands, leaving behind distinct noise patterns, artifacts, and structural markers.

> **Mental Model:** Think of agentic offensive frameworks as hyper-caffeinated junior pentesters who execute hundreds of commands per hour—some brilliant, many redundant—leaving unique structural fingerprints like unique prefixes and hardcoded delimiters in logs.

### Key Terms Glossary
- **Windows PowerShell EncodedCommand Parameter:** A parameter allowing scripts to be passed as Base64-encoded strings to bypass command-line parsing issues or simple string filters ([about_PowerShell_exe - PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1#-command)).
- **Microsoft SQL Server Stored Procedures xp_cmdshell:** An extended stored procedure that allows system administrators to execute operating system commands directly from a T-SQL context ([Server Configuration: xp_cmdshell - SQL Server](https://learn.microsoft.com/sr-cyrl-rs/%20sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option?view=sql-server-linux-2017)).
- **SQL Server Agent Jobs:** A scheduled sequence of automated tasks or scripts managed within SQL Server to handle routine maintenance and execution tasks ([Create Jobs](https://learn.microsoft.com/en-in/ssms/agent/create-jobs)).
- **Intent IDs:** Unique sequence or tracking numbers embedded by agentic frameworks to identify specific sub-goals or sub-tasks assigned during an automated attack chain.
- **Artifact Prefixes (`zz` / `artx`):** Consistent naming conventions and staging file patterns left behind by specific offensive automation tooling during staging and execution.

---

## 1. Full Original Article (Annotated Verbatim)

### Introduction

*Acknowledgements: Special thanks to Harlan Carvey, Adam Brown, Michael Tigges, Andrew Brandt, Laura Baginska, Alex Aguilar, Josh Allman, Dray Agha, and Peter Moote for their contributions to this investigation and writeup.*

### Background

In July, an LLM-driven open source framework called ARTEX was published by developer "Autumn-27" on GitHub. ARTEX was designed to be a pentesting framework, and it works by building a graph of discovered assets and then exploring multiple potential attack paths in parallel. This helps operators chain techniques and scale activity across targets more quickly.

[Attackers adopted the framework quickly.](https://www.huntress.com/blog/connectwise-attack-ai) The original ARTEX developer removed the GitHub repository in October after public disclosure of its malicious usage, but the framework continues to proliferate, and as of November [researchers](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/) have identified at least 1,600 publicly exposed ARTEX console instances.

On November 13, the FBI [released a Flash alert](https://www.ic3.gov/CSA/2026/261113.pdf?ref=404media.co) warning (followed by a [December 5 Public Service Announcement](https://www.ic3.gov/PSA/2026/PSA261205)) about how several threat actors continue to use the platform to conduct campaigns targeting organizations globally. A [December 4 *New York Times* article](https://www.nytimes.com/2026/12/04/us/politics/ai-china-computer-security.html) also pointed to ARTEX being linked to several recent intrusions on U.S. government agencies, including ones impacting the CIA, FBI's National Crime Information Center and the Agriculture Department.

As the U.S. Cybersecurity and Infrastructure Security Agency (CISA) [recently highlighted](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks), ARTEX is also one of several agentic offensive frameworks that threat actors have abused. Others have included Cairn, PentAGI, HexStrike, and CyberStrike AI. We can expect to see further use of such AI frameworks in the future.

Since November 15, the Huntress SOC has seen activity that we assess is linked to ARTEX in at least four incidents. Below, we are highlighting certain artifacts and characteristics linked to these intrusions so that defenders can better understand incidents that involve this framework.

### Investigating intrusions likely linked to ARTEX

When an intrusion occurs, our SOC sifts through Windows Event Logs, Endpoint Detection and Response (EDR) telemetry, and other evidence trails that give us clues pointing to important information about the incident, including how an attack occurred and what threat actors were able to do after initial access.

The investigation process is the same when attackers use ARTEX or other agentic offensive frameworks. Attackers are still relying on the same techniques, and targeting the same weaknesses in businesses. These techniques leave behind the same kinds of artifacts that we're used to seeing in the day-to-day, whether its records of failed login attempts, reconnaissance, or credential hunting commands.

So what *is* different? Across every incident the SOC has handled that we have assessed to be linked to an agentic offensive framework, what sticks out is the sheer breadth of commands and the extremely fast pacing of the incident. In one incident on November 26, for instance, we saw an agent executing more than 270 commands in under an hour, with 82 of those happening in a single 10-minute interval.

*Figure 1: Breakdown of commands during a one-hour period in one incident*

These bursts of activity have been well-documented, both by [security researchers](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) and by the FBI in its Flash alert, which outlined how ARTEX significantly lowers the "bar to entry" by letting low-skill actors run complex operations against many targets at once, increasing both the speed and volume of attacks beyond what is humanly possible.

These incidents moved at breakneck speed from the start, but when we picked apart the logs and sifted through EDR telemetry, we saw behavioral indicators and characteristics that acted as supporting correlation clues. These may prove helpful in better understanding the types of breadcrumbs that a potential ARTEX-assisted incident leaves behind.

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

> **Analyst Notes (Under the Hood):**
>
> ### Analyst Notes
>
> * **Under the Hood (`sqlservr.exe` child processes):** Legitimate database engines rarely spawn command shells (`cmd.exe`, `powershell.exe`) directly. When `sqlservr.exe` spawns a process, it typically traces back to extended stored procedures like `xp_cmdshell` or abused SQL Server Agent jobs [Create Jobs](https://learn.microsoft.com/en-in/ssms/agent/create-jobs). Monitor process creation telemetry (Sysmon Event ID 1 or EDR process trees) where parent image equals `sqlservr.exe`.
> * **PowerShell Obfuscation:** The `-EncodedCommand` parameter accepts UTF-16LE encoded strings, frequently leveraged to bypass basic string-matching signatures [about_PowerShell_exe - PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1#-command). Always decode these blobs during triage; automated pipelines should extract the Base64 payload, convert from UTF-16LE, and parse the resulting AST for nested obfuscation.
> * **Noisy Operational Artifacts:** Repetitive test commands like `Write-Output` or repeating character paddings (`AAAAAAAA...`) are characteristic of LLM-driven agentic loops testing command execution boundaries or verifying output parsing channels before executing secondary stages. 
> * **Go Deeper:** Correlate anomalous `sqlservr.exe` process trees with `SQLSERVERAGENT` operational logs and Event ID 208 failures. Job names featuring randomized alphanumeric prefixes (`zz*`) alongside rapid authentication spikes indicate automated persistence or staging mechanisms.

### Other patterns: truncated commands, strange strings

Across different likely ARTEX-assisted attacks we have seen, there have been several patterns of truncated commands, unique markers (such as `===`), particular `zz` test strings and nonsensical echo output.

We saw many of these patterns during a November 26 incident involving an organization that was being onboarded to Huntress mid-compromise. The incident started with the Tomcat account on an impacted host running commands, followed by a payload download and execution, system discovery, a second payload download, and a request for AWS instance role credentials. Further investigation into this incident showed that an unauthorized script was added to checkout pages to capture payment information, and a persistence mechanism repeatedly restored it if removed. The investigation also found that attackers had accessed sensitive credentials and secrets, tampered with the software build and deployment pipeline, and altered or removed some system logs in an attempt to hinder the investigation.

### Catching zzs

We saw various strings and files containing `zz`, which is a characteristic of ARTEX-aligned attacks that has previously been publicly reported by [Strand Intelligence](https://strandintelligence.com/blog/anatomy-of-artex-infrastructure-indicators-and-implications).

During the November 26 incident, numerous `.jsp` files that were dropped including this prefix (a command later deleted numerous `/tmp/zz*.jsp` files, `/tmp/zzorig.txt` and several Tomcat work directories), while another command listed the log files and counted lines containing `zz`.

*Figure 3: Numerous* `.jsp` *files with the* `zz` *prefix found in the November 26 incident*

In this incident, we also saw several leaked Chinese characters. The command below first reviewed Tomcat access logs for entries containing `zz`, displayed the latest log lines, and tested whether TCP port 9099 was reachable on the host.

`-c cd /usr/local/tomcat/logs; ls -la --time-style=+%H:%M access_log* 2>/dev/null | tail -5; echo '--- 各文件含 zz 的行数'; for f in access_log*.txt; do printf '%s: ' "$f"; grep -c 'zz' "$f" 2>/dev/null; done; echo '--- 最新行'; tail -2 access_log.txt 2>/dev/null; echo '--- 9099 是否关闭'; (echo > /dev/tcp/[redacted]/9099) 2>/dev/null && echo OPEN || echo CLOSED`

The Chinese phrases were only printed as section labels: "各文件含 zz 的行数" means "number of lines containing zz in each file," "最新行" means "latest lines," and "9099 是否关闭" asks whether port 9099 is closed. These don't change the command's behavior.

Notably, we're starting to see other languages spawn across different versions of ARTEX. For instance, [this repository](https://github.com/jiwoochris/artex-global) (a global-edition fork of ARTEX, based on the upstream Autumn-27/ARTEX project) adds a multilingual UI and supports English, Korean, Chinese, Spanish, and Japanese. Changing the setting affects the UI and user-facing agent responses, reports, and summaries to add a language directive to agent prompts, while leaving the internal reasoning prompts in their original language.

> **Analyst Notes (Under the Hood):**
>
> **Analyst Notes**
>
> * **Under the hood (Bash TCP pseudo-devices):** The snippet leverages Bash's built-in TCP redirection (`/dev/tcp/host/port`) to perform a lightweight port check without dropping external binaries like `nc` (Netcat) or `nmap` onto the compromised web server. 
> * **Tradecraft & Detection:** Attackers routinely script multi-step validation checks (listing logs, grepping artifacts, probing internal/external ports) into single one-liners to minimize interactive terminal dwell time. 
> * **Normal vs. Abnormal:** Tomcat web application paths like `/usr/local/tomcat/logs/` or `/tmp/` rarely house files matching generic prefixes like `zz*.jsp`. Monitoring process creation lineage from Java web server processes (`java` spawning `sh`, `bash`, or `rm`) instantly flags web shell management or staging activities.
> * **Go deeper:** When parsing obfuscated PowerShell launching tasks or encoded web shell droppers across related infrastructure, review baseline parameter behaviors outlined in [about_PowerShell_exe - PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1#-command).

### Intent IDs

Agentic offensive framework intent IDs are another indicator that's been publicly discussed by [security research teams like Wiz](https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn). Intent IDs are sequence numbers that agentic offensive frameworks (like ARTEX and Cairn) assign to individual attack sub-goals (or "intents"). Because the framework includes an ID in the agent's prompt or workspace, the model can accidentally reuse it in artifacts it creates, such as filenames, account names, or cloud-resource labels. For ARTEX, an intent ID typically looks like `i` followed by a number, with no fixed number of digits.

These types of leaked Intent IDs are something the Huntress SOC has seen in incidents that we have assessed are likely linked to ARTEX. For instance, in a December 1 incident, we saw a command that we assessed contained an intent ID : `i34211`.

*Figure 4: An intent ID in a recent investigation*

### 'Artx' files and leaked LLM delimiters

We have also seen files and file contents that are named "artx" across incidents we assess to be related to ARTEX. In one incident on November 15, for instance, we saw files like: `C:\Windows\Temp\artx_*`and `C:\Users\Public\artx*.ps1`.

Finally, we've also seen formatting of commands possibly linked to ARTEX that use what we assess to be leaked LLM delimiters, wrapping some of its output in hyphens or equals signs, such as:

`cmd /c echo ==EC2==`

`cmd /c echo ==WEBCONFIG==`

### Agentic offensive framework abuse

Because these attacks are so noisy, defenders can proactively work to best sniff out this activity by centralizing security and operational logs in a separately monitored, tamper-protected SIEM. They can also detect ARTEX-enabled intrusions by monitoring for activity spikes, disabled security tools, and unusual outbound traffic that may indicate exploitation or data exfiltration.

While the characteristics of ARTEX-assisted attacks we've seen above can help investigators untangle where AI is being used in attacks, the security basics are still very much key to stopping these attacks.

It's still vital that organizations continue to apply the same defensive measures, including limiting internet-facing assets, implementing effective patch management strategies, adopting multi-factor authentication (MFA), and segmenting networks.

### Indicators of Compromise (IOCs)

| **Item** | **Description** | |---|---| | `C:\Windows\Temp\artx_*` | Files with the `artx_`prefix observed in a November 15 incident. | | `C:\Users\Public\artx*.ps1` | PowerShell scripts with the `artx` prefix observed in the same incident. | | `/tmp/zz*.jsp` | `zz`-prefixed JSP files during a November 26 Tomcat intrusion. |

---

## 2. Primitive Transfer Bridge
- **macOS:** Automated scripts or LLM-driven tools targeting macOS frequently generate dense bursts of local execution traces (e.g., rapid terminal history pollution, localized python execution, and structured temporary files in `/tmp`).
- **AWS / IAM / Cloud:** Autonomous intrusion tools aggressively probe cloud control planes, searching for metadata endpoints and instance profile credentials to pivot from host compromise to cloud resource enumeration.
- **SaaS / Enterprise Apps:** Automated agents target enterprise web applications (like Tomcat or SQL Server), dropping persistent web shells (`zz*.jsp`) and executing rapid discovery loops that deviate sharply from standard user workflows.

## 3. Safe Personal-Mac Lab (5–10 Min)
```bash
python3 -m venv /tmp/lab_venv
/tmp/lab_venv/bin/python -c '
import base64
import json

# Simulate structured telemetry data generated by an agentic framework
payload = {
    "intent_id": "i34211",
    "prefix": "zz",
    "commands_executed": 82,
    "status": "noisy_execution"
}

encoded_payload = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8")
print(f"Encoded Telemetry Payload: {encoded_payload}")

decoded_payload = json.loads(base64.b64decode(encoded_payload).decode("utf-8"))
print(f"Round-trip Verification Successful: Intent ID -> {decoded_payload[\"intent_id\"]}")
'
rm -rf /tmp/lab_venv
```

---
## 4. Verified Sources & Further Reading
- **Windows PowerShell EncodedCommand Parameter** — [about_PowerShell_exe - PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe?view=powershell-5.1#-command)
- **Microsoft SQL Server Stored Procedures xp_cmdshell** — [Server Configuration: xp_cmdshell - SQL Server](https://learn.microsoft.com/sr-cyrl-rs/%20sql/database-engine/configure-windows/xp-cmdshell-server-configuration-option?view=sql-server-linux-2017)
- **SQL Server Agent Jobs** — [Create Jobs](https://learn.microsoft.com/en-in/ssms/agent/create-jobs)
