# pyxcp Supply Chain Compromise Uncovers Widespread Malware Distribution Across GitHub

socket.dev · 2026-12-23 · [read original ↗](https://socket.dev/blog/pyxcp-compromise)

---

> **Context:** A developer's GitHub account and repositories were compromised, allowing an attacker to inject malicious code into CI/CD pipelines, alter software build artifacts, and hijack automated package publishing mechanisms.

> **Mental Model:** Attackers compromised legitimate code repositories and publishing workflows to distribute malicious software updates and precompiled binaries, leveraging the ambient trust of established open-source tools to target developers and end-users.

### Key Terms Glossary
- **PyPI:** The official third-party software repository for Python, which allows developers to publish and download Python packages via tools like pip.
- **GitHub Actions:** A continuous integration and continuous delivery (CI/CD) platform built into GitHub that automates software build, test, and deployment pipelines through configuration files.
- **OIDC (OpenID Connect):** An identity layer on top of OAuth 2.0 that allows workflows to securely exchange tokens with cloud services (such as AWS or PyPI) without storing long-lived static API secrets.
- **Supply Chain Compromise:** A cyberattack vector where an adversary infiltrates software dependencies, build tools, or distribution infrastructure to inject malicious code into legitimate applications.
- **Credential Harvesting:** The unauthorized collection of authentication material: such as API keys, passwords, or tokens: to enable subsequent access to restricted systems or accounts.

### Introduction

Compromised GitHub repositories were used to harvest CI/CD credentials, publish malicious PyPI packages, and distribute a custom Windows malware loader.

- Karlo Zanki

![pyxcp Supply Chain Compromise Uncovers Widespread Malware Distribution Across GitHub](https://cdn.sanity.io/images/cgdhsj6q/production/2b5e8238df55bd3c4d0f8b2e11a6b8cb791712eb-1672x941.png?w=1280&q=95&fit=max&auto=format)

Socket's Threat Research Team analyzed two malicious releases of the PyPI package `pyxcp`, published on December 9, 2026. `pyxcp` is a Python implementation of the Universal Measurement and Calibration Protocol (XCP), widely used in automotive and embedded systems development for measurement, calibration, and communication with electronic control units (ECUs).

Further investigation revealed that the package maintainer's GitHub repositories had been subjected to multiple waves of malicious activity over the preceding weeks, involving credential harvesting, malware distribution through GitHub release assets, and the publication of malicious PyPI packages.

During the investigation, Socket discovered an identical Windows executable distributed through release assets across nearly every repository belonging to the maintainer. Further investigative pivots revealed the same binary distributed under dozens of different filenames through unrelated GitHub repositories, exposing a broader malware distribution operation that extends well beyond the `pyxcp` compromise.

> **This is Part 1 of a two-part research series.** It examines the `pyxcp` compromise, the malicious activity observed across the maintainer's GitHub repositories, and its links to a broader malware distribution operation. Part 2 provides a detailed technical analysis of the UCX malware loader, its configuration format, build revisions, associated bundler, and identified malware artifacts. *[Part 2 — link to follow]*

> **Analyst Notes (Under the Hood):**
>
> Attackers compromised maintainer GitHub repositories to harvest CI/CD credentials, push malicious PyPI packages, and stage a Windows malware loader.

### Affected Packages

- [`pkg:pypi/pyxcp@0.31.1`](https://socket.dev/pypi/package/pyxcp/overview/0.31.1/tar-gz) — published December 9, 2026, 00:39 UTC
- [`pkg:pypi/pyxcp@0.31.2`](https://socket.dev/pypi/package/pyxcp/overview/0.31.2/tar-gz) — published December 9, 2026, 16:34 UTC

Versions 0.31.0 is unaffected. Version 0.31.2 includes a test intended to verify the removal of the malicious launcher, despite the launcher remaining present in the distributed package. Both malicious releases have since been removed from PyPI.

> **Analyst Notes (Under the Hood):**
>
> PyPI versions 0.31.1 and 0.31.2 of `pyxcp` were compromised, introducing native launcher code while version 0.31.0 remained unaffected.

### Malicious Package Functionality and Platform-Specific Impact

The malicious functionality is split across two components of the project, and differences in how those components were packaged determine which installations were exposed to the malicious execution chain.

**The launcher** resides in the project's C++ extension wrapper, `pyxcp/cpp_ext/extension_wrapper.cpp`. It is compiled into the native extension module loaded by Python and executes automatically when the module is imported.

The launcher takes several steps to remain unobtrusive. It operates on a detached thread, introduces a randomized delay, launches a separate helper process detached from the terminal, and suppresses its output. This separates the subsequent network activity from the initial module import.

**The downloader** is a separate native helper built from `pyxcp/native/Fetch.c`. It connects to `dl[.]deployreport[.]io` on port 8897 over plain HTTP, writes the downloaded content to `/tmp/pyxcp-tcg.bin`, makes the file executable, and executes it without verifying its authenticity or integrity.

The two components were distributed differently across platforms:

- **Linux distributions contained both components.** Importing the affected module could trigger the complete malicious execution chain, resulting in the download and execution of an attacker-controlled payload.
- **Windows wheels contained the launcher but not the downloader.** The project's packaging configuration excluded the compiled helper from the Windows wheels. Although the launcher executed on import, the absence of the helper prevented the malicious execution chain from completing.

The launcher also implements a kill switch through the `PYXCP_TIMING_STUB` environment variable. Setting its value to `0` disables the malicious execution chain.

> **Analyst Notes (Under the Hood):**
>
> The C++ extension wrapper spawns a detached thread on module import to execute a downloader binary over plain HTTP without integrity checks.

### Abuse of the PyPI Publishing Workflow

The repository's publishing workflow was configured to publish packages to PyPI following pushes to either `master` or `develop`, using OIDC-based trusted publishing. The publishing job was not restricted to release tags or protected by an environment approval requirement.

This allowed an attacker with the ability to push malicious changes to either branch to trigger package publication without obtaining a separate PyPI publishing token.

The resulting malicious releases carried valid publishing attestations. These attestations establish the identity of the authorized publishing mechanism but do not establish that the published package is free of malicious code.

In this case, the legitimate publishing mechanism itself was abused to distribute malicious packages.

> **Analyst Notes (Under the Hood):**
>
> OIDC-based trusted publishing workflows lacked branch or tag restrictions, allowing attackers who pushed to master or develop to automatically mint valid publishing attestations.

### Three Waves of Malicious Activity

Socket identified three distinct waves of malicious activity across the maintainer's GitHub repositories between November 24 and December 8, 2026. These involved broad credential harvesting, malware distribution through GitHub release assets, and targeted collection of PyPI credentials.

Additional malicious modifications to repositories hosting websites were observed earlier in November and are discussed separately.

![Figure](https://cdn.sanity.io/images/cgdhsj6q/production/a3ade410fb912a715598ec40f8f1c60e90a77175-1920x2436.png?w=1600&q=95&fit=max&auto=format)

> **Analyst Notes (Under the Hood):**
>
> Attackers operated across three distinct waves from late November to early December 2026, executing repository-wide credential theft and release asset poisoning.

### Wave 1 — November 24, 2026: Broad Credential Harvesting

Between 05:51 and 05:53 UTC, a malicious GitHub Actions workflow was committed to 24 repositories belonging to the maintainer.

Each workflow was introduced as a new file with a randomized filename on a short-lived branch that was deleted following execution. A randomized comment was added to each workflow, producing a different file hash across repositories. All 24 commits carried the same commit message, including the same randomized suffix — `chore: sync ci irxun2` — providing a common identifier for this wave of activity.

The workflow collected secrets accessible through the GitHub Actions secrets context, including secrets not explicitly referenced by existing workflows. By targeting the environments configured in individual repositories, it also attempted to access environment-scoped secrets.

The collected values were encoded and written to the workflow execution logs, bypassing GitHub's secret masking mechanism. This approach did not require a direct outbound connection to attacker-controlled infrastructure, making the credential collection less visible to conventional network-based exfiltration monitoring.

The workflow also requested an OIDC identity token with an Azure federation audience, potentially enabling authentication to Azure environments with matching federated identity configurations.

The malicious workflow runs were subsequently deleted. Other workflows triggered by the same pushes remained visible, providing evidence of selective removal of the malicious execution logs.

The credential-harvesting workflow is a modified variant of the workflow associated with the [Gheist campaign](https://www.wiz.io/blog/gheist-attempted-scaled-abuse-of-stolen-github-tokens-stumbles). The workflow filename, workflow name, job and step names, branch prefix, and commit message were randomized, while an additional Azure OIDC token request was introduced.

> **Analyst Notes (Under the Hood):**
>
> Workflows harvested GitHub Actions secrets, abused environment contexts, and encoded values into logs to bypass secret masking without external network calls.

### Wave 2 — November 29, 2026: Malware Distribution Through GitHub Release Assets

Five days later, between 08:04:03 and 08:05:50 UTC, GitHub releases were published across 24 repositories belonging to the same maintainer, all within 107 seconds. All 24 repositories still serve the executable as of December 23, 2026; none has been cleaned in the three and a half weeks since it was planted.

The speed and consistency of the activity indicate that the release publication was automated.

Each release contained a single Windows executable named after the repository to which it was attached. This naming convention allowed the malicious executables to resemble legitimate project-specific build artifacts.

Despite their different filenames, every executable distributed during this wave was identical.

- SHA-256: `acebd909a7cdc6d7de86522ba34866af2c2d45c2b99d87bec9bee9205192b002`
- File size: 61,598 bytes
- File type: PE32+ executable (GUI), x86-64, stripped

Regardless of the legitimate functionality of each project — whether a C library, a Python extension, a KNX stack, or a static website — the attached executable was the same.

The distribution of this binary provided the starting point for the broader malware investigation described in the following sections.

> **Analyst Notes (Under the Hood):**
>
> The exact 61,598-byte PE32+ binary was injected across 24 repos in under 107 seconds via automated release scripts, weaponizing release assets while preserving native project names.

### Wave 3 — December 2 and December 8, 2026: Targeted PyPI Credential Harvesting

On December 2 at 22:54 UTC, and again on December 8 at 13:35 UTC, a malicious workflow named `deps-audit.yml` was introduced.

Unlike the broad credential-harvesting workflow observed on November 24, this workflow specifically targeted two secrets associated with PyPI authentication, encoding their values and writing them to the workflow execution logs.

On December 9 at 00:48 UTC, `pyxcp` version 0.31.1 was published with the malicious launcher. Following an apparent cleanup attempt, version 0.31.2 was published at 17:19 UTC with the malicious functionality still present.

Although the targeted credential-harvesting activity preceded the publication of the malicious packages, the releases were published through the repository's OIDC-based publishing workflow. Socket has not established whether the collected PyPI credentials were valid or used in the subsequent package compromise.

> **Analyst Notes (Under the Hood):**
>
> The deps-audit.yml workflow pivoted from broad token exfiltration to targeted PyPI secret harvesting via log encoding, immediately preceding the v0.31.1 and v0.31.2 package drops.

### Assessing the Relationship Between the Three Waves

The three waves may represent different stages of a coordinated operation or separate intrusions involving access to the same compromised GitHub account.

One possible explanation is that the activities were conducted by a single threat actor. The transition from broad credential harvesting in Wave 1 to the targeted collection of PyPI credentials in Wave 3 is consistent with an operator who had already collected other available credentials and subsequently returned to obtain or verify access to a specific capability.

The targeted collection could also indicate that previously collected PyPI credentials had been rotated while the threat actor retained access to the GitHub repositories.

However, the same activity could reflect a separate threat actor with a different operational objective. Compromised developer credentials can circulate between threat actors, allowing multiple independent operations to target the same accounts.

While the chronology provides a possible indication of operational continuity, Socket has not established a technical link sufficient to attribute all three waves to a single threat actor.

> **Analyst Notes (Under the Hood):**
>
> Temporal progression from broad reconnaissance to targeted publishing credentials aligns with either progressive operator escalation or distinct secondary threat groups reusing compromised accounts.

### Widespread Malware Distribution Through GitHub Release Assets

Further investigation into the executable distributed through the `pyxcp` maintainer's repositories revealed the same binary in numerous unrelated GitHub repositories.

Targeted examination of 52 repositories associated with the observed activity returned 49 matches. The remaining three repositories had no published releases. Every matching executable had the same SHA-256 hash as the binary distributed through the maintainer's repositories.

Additional searches of publicly accessible data revealed the same binary distributed under dozens of distinct filenames.

These observations represent only a portion of the distribution activity. Limitations in GitHub's search capabilities, deleted repositories and release assets, and the absence of comprehensive historical visibility prevent a reliable estimate of the total number of affected repositories.

The observed filenames and hosting repositories fall into three categories, reflecting different approaches to malware distribution.

> **Analyst Notes (Under the Hood):**
>
> Targeted queries across 52 candidate repositories returned 49 exact hash matches for the payload, though global metrics remain obscured by deleted artifacts and platform search limits.

### Compromised Maintainer Repositories

These are legitimate projects with established development histories and existing users, including repositories belonging to the `pyxcp` maintainer.

The malicious executable is named after the project hosting it, allowing the release asset to inherit the credibility of an established project and its maintainer.

This distribution method is particularly concerning because users may download malicious release assets while interacting with a project they already trust.

> **Analyst Notes (Under the Hood):**
>
> Injecting binaries into official release assets abuses built-in trust models, causing users to execute malicious payloads disguised as routine project updates.

### Forks of Well-Known Projects

The same executable was also distributed through forks of widely recognized open source projects.

These forks retain the original project's development history, while a newly introduced release carries the malicious executable. In one observed case, the upstream project's releases followed an entirely different naming convention, making the malicious release asset a distinct outlier among more than 150 legitimate releases.

This approach leverages the reputation of recognizable open source projects without requiring direct compromise of their upstream repositories.

> **Analyst Notes (Under the Hood):**
>
> Attackers created malicious forks of prominent open-source projects, attaching anomalous release assets to exploit borrowed brand equity without breaching upstream maintainers.

### Purpose-Built Lure Repositories

A third category consists of repositories created specifically to distribute the malicious executable, using lures such as game cheats, aimbots, hardware ID spoofers, and purportedly free or cracked versions of commercial software.

These repositories exhibit characteristics consistent with artificially generated projects, including filler source files, incoherent directory structures, source code presented as compiled libraries, and purportedly encrypted data that could not be decoded using its claimed format.

Some repositories also use scheduled GitHub Actions workflows that periodically update a date and commit the change, creating the appearance of ongoing project maintenance.

Rather than documenting legitimate project functionality, the repositories' README files primarily serve as social engineering lures, instructing users to download and execute the malicious binary with administrative privileges.

The distribution of an identical executable across all three repository categories establishes that the malware distribution activity observed in the `pyxcp` maintainer's GitHub account was part of a substantially broader operation.

> **Analyst Notes (Under the Hood):**
>
> Attackers deploy fake utility repos featuring auto-incrementing commit timestamps to fake active maintenance and social engineer users into running administrative-privilege payloads (general reasoning, verify).

### The UCX Loader and the Scale of the Campaign

The executable's version metadata identifies its vendor as Silvergate Labs, which appears to be a fabricated company identity.

Pivoting on this vendor metadata revealed another malicious binary:

- SHA-256: `a8d400fce073cf570b3224f672fcbded5f9204547fe6e2b70fd2f14f5a820f04`
- First seen: November 5, 2026, 23:21:03 UTC

Technical analysis revealed that both executables use the same custom malware loader, which Socket refers to as **UCX**, based on a string marker present within the binaries. The November 5 binary is an early build of the loader. Hunting for the loader's markers discovered more than 40 related samples, the earliest being a prototype first seen on November 4, 2026. That predates the first credential-harvesting wave observed in the `pyxcp` maintainer's repositories by nearly three weeks, establishing that the malware family was already in circulation before the December package compromise.

The loader analyzed here is used in combination with a custom bundler that Socket refers to as **MimoSplice**. Across the identified artifacts, UCX is used to deliver several different final payloads.

The number of distinct UCX artifacts represents a separate measure of the malware family's observed distribution and should not be confused with the number of filenames under which the identical executable was distributed or the number of GitHub repositories hosting it.

The use of UCX to deliver multiple distinct final payloads raises the possibility that the loader is shared across multiple operations or used as part of a single threat actor's broader toolkit.

Consistent patterns in the fabricated vendor metadata suggest a common build process, but do not establish common operational control. Socket has not identified evidence sufficient to determine whether UCX is privately operated, shared among threat actors, or offered as a malware service.

The Linux and Windows payloads delivered through the malicious `pyxcp` releases are not part of the UCX malware family. The connection between the two distribution activities was established through their presence in the same compromised maintainer account, rather than through shared malware code.

The technical analysis of the UCX loader, its configuration format, build revisions, associated bundler, and the broader set of malware artifacts is the subject of Part 2 of this research series.

> **Analyst Notes (Under the Hood):**
>
> The UCX loader predates the pyxcp compromise by weeks, utilizing a custom MimoSplice bundler and Silvergate Labs metadata to deliver multiple distinct final payloads across Linux and Windows targets.

### Malicious Script Injection Into GitHub-Hosted Websites

GitHub release assets were not the only distribution surface observed during the investigation.

In several affected repositories, releases carrying the malicious executable referenced commits that also contained unauthorized modifications to the project's web content. This overlap suggests a possible operational relationship between the two distribution methods, although it does not independently establish that both were conducted by the same threat actor.

![Figure](https://cdn.sanity.io/images/cgdhsj6q/production/99773b1f4d3172aaf00b900f326303b6a67507ef-2236x1576.png?w=1600&q=95&fit=max&auto=format)

This additional method targets repositories configured to deploy as websites. The site's entry page was modified to load a remote script from external infrastructure associated with the malicious activity, potentially turning the legitimate website into an additional malware delivery surface.

Subsequent modifications relocated the malicious script loader from the site's entry page into the project's build input files — the source files processed by a bundler when generating the deployed website.

Relocating the malicious loader into these files makes the injection less apparent during a review of the site's entry page while allowing it to be incorporated into subsequent production builds.

Unlike malicious release assets, repositories containing the injected browser loader can be located using [GitHub code search](https://github.com/search?q=%3Cstyle%3Ehtml%2Cbody%7Bmargin%3A0%3Bheight%3A100%25%3Bbackground%3A%23101418%7D%3C%2Fstyle%3E&type=code) by searching for a distinctive code pattern associated with the injection. However, the search results are limited to repositories that remain publicly accessible and indexed by GitHub. They do not account for repositories that have been removed or those from which the malicious code has already been cleaned, meaning the results reflect only a portion of the overall activity.

Socket was unable to retrieve the content served by the remote infrastructure and therefore could not determine the functionality of the payload delivered to browsers.

> **Analyst Notes (Under the Hood):**
>
> Attackers injected remote script loaders directly into website source files and build input bundles for repos configured as GitHub Pages sites, bypassing simple entry-page checks (general reasoning, verify).

### Relationship to Gheist, wfx-loot, and GhostAction

The credential-harvesting workflow observed during Wave 1 is a modified variant of the workflow associated with the Gheist campaign.

Several of the techniques observed in this workflow have also appeared in other GitHub credential-harvesting campaigns, including wfx-loot, publicly documented in November 2026, and GhostAction, disclosed by GitGuardian in September 2025.

The reuse of publicly documented techniques and credential-harvesting workflows limits their value as indicators of common threat actor attribution.

During the investigation, Socket observed the same malicious executable distributed through accounts that had also been targeted by the unmodified Gheist workflow. Evidence of this activity dates back to October 22, approximately one month before the modified variant was observed in the `pyxcp` maintainer's repositories.

The same executable was therefore distributed through accounts targeted by both the original credential-harvesting workflow and its modified variant.

However, only a subset of the repositories hosting the malicious executable retained evidence of Gheist-associated workflows. Given the deletion of branches, workflow execution logs, and repositories, the absence of such evidence does not establish that credential-harvesting activity did not occur.

The overlap between credential harvesting, malicious release publication, and website script injection suggests possible operational relationships between these activities. One explanation is that a single threat actor leveraged compromised GitHub accounts for multiple objectives, including credential theft, package compromise, and malware distribution.

Alternatively, multiple threat actors may have obtained access to the same compromised accounts through shared or previously exposed credentials.

Automated tooling further complicates attribution. Similarities in execution speed, workflow structure, and repository modification patterns may reflect the use of common automation rather than common operator identity.

Socket has not established whether all the observed activity represents a single coordinated campaign or multiple overlapping operations.

The initial compromise vector also remains unknown. All malicious activity described in this investigation was observed after unauthorized access to the affected repositories had already been obtained.

The wider campaign that led to the compromise of pyxcp remains active, and the executable injected into GitHub release artifacts can still be downloaded from release pages across unrelated accounts.

> **Analyst Notes (Under the Hood):**
>
> The campaign bridges known credential-harvesting frameworks like Gheist, wfx-loot, and GhostAction with automated release poisoning, though initial access vectors remain unknown due to wiped audit trails.

### For pyxcp Users

- Remove `pyxcp` versions 0.31.1 and 0.31.2 from environments, dependency manifests, and lockfiles. Migrate to an unaffected version.
- Treat Linux systems on which an affected version was imported as potentially compromised and conduct an appropriate incident response investigation.
- Examine affected systems for `/tmp/pyxcp-tcg.bin` and processes masquerading as `python3-config`.
- Review network telemetry for connections to `dl[.]deployreport[.]io` on port 8897 and requests to `/updates/linux64/latest`.
- Watch for direct DNS queries to `1.1.1.1` and outbound connections on port 8897.
- Assess the potential exposure of credentials accessible to affected processes and rotate potentially compromised credentials from a trusted environment.

> **Analyst Notes (Under the Hood):**
>
> Scan endpoints for `/tmp/pyxcp-tcg.bin`, `python3-config` process masquerading, and outbound HTTP telemetry to `dl[.]deployreport[.]io` on port 8897 referencing https://socket.dev/pypi/package/pyxcp/overview/0.31.1/tar-gz.

### For Potentially Affected Maintainers

- Treat secrets accessible to malicious GitHub Actions workflows as potentially exposed, including environment-scoped secrets, and rotate them.
- Identify and revoke the compromised credentials that enabled unauthorized repository access.
- Review GitHub Actions execution history and available audit logs for unauthorized workflows, deleted workflow runs, short-lived branches, and suspicious commits.
- Audit GitHub release assets against the expected build artifacts of each project. Remove unauthorized releases and notify potentially affected users.
- Review website build input files, including `src/main.js`, `src/main.ts`, `src/main.jsx`, and `app/layout.tsx`, for unauthorized script loaders. Verify deployed website artifacts and rebuild from trusted source revisions.
- Review Azure federated identity configurations and AWS role trust relationships for unauthorized or overly permissive access.

> **Analyst Notes (Under the Hood):**
>
> Audit OIDC trust relationships, environment secrets, and website frontend bundles for injected loaders across frameworks like React and Next.js (general reasoning, verify).

### Malicious Packages

- [`pkg:pypi/pyxcp@0.31.1`](https://socket.dev/pypi/package/pyxcp/overview/0.31.1/tar-gz)
- [`pkg:pypi/pyxcp@0.31.2`](https://socket.dev/pypi/package/pyxcp/overview/0.31.2/tar-gz)

> **Analyst Notes (Under the Hood):**
>
> Referred to in [https://socket.dev/blog/pyxcp-compromise](https://socket.dev/blog/pyxcp-compromise) as part of the targeted PyPI package drops.

### SHA-256 Hashes

- `acebd909a7cdc6d7de86522ba34866af2c2d45c2b99d87bec9bee9205192b002` — malicious executable distributed through GitHub release assets
- `a8d400fce073cf570b3224f672fcbded5f9204547fe6e2b70fd2f14f5a820f04` — related UCX binary identified through vendor metadata

> **Analyst Notes (Under the Hood):**
>
> The SHA-256 hash `acebd909a7cdc6d7de86522ba34866af2c2d45c2b99d87bec9bee9205192b002` identifies the exact PE32+ binary distributed via GitHub release assets.

### Network Indicators

- `dl[.]deployreport[.]io:8897` — pyxcp payload download endpoint
- `sfqt6[.]com/ki9ao4wpdn/api` — injected browser loader endpoint

Blocks risky dependencies before they reach your environment

> **Analyst Notes (Under the Hood):**
>
> Exfiltrates data and downloads second-stage components via telemetry domains such as `dl[.]deployreport[.]io` (general reasoning, verify).

---

## Case Card

### Automatic Execution on Import via Native Extension Wrapper

A C++ extension wrapper compiled into a native module executes automatically when imported by Python. It launches a detached background thread that runs helper processes without user interaction.

**The assumption that failed:** Builders assumed that importing a dependency library is a safe, read-only operation.

**Primitive:** A normal startup feature runs whatever is placed there (seed). The system's own scheduling or loading features keep the attacker running.

**Ask of any system:** What runs automatically here, and who can write to it?

**Moves:** Read the code the product ships

**How they found it:**

1. The launcher resides in the project's C++ extension wrapper, pyxcp/cpp_ext/extension_wrapper.cpp. It is compiled into the native extension module loaded by Python and executes automatically when the module is imported. ([source](https://socket.dev/blog/pyxcp-compromise): "The launcher resides in the project's C++ extension wrapper, pyxcp/cpp_ext/extension_wrapper.cpp. It is compiled into the native extension module loaded by Python and executes automatically when the module is imported.")

### Unauthenticated Payload Download Without Integrity Verification

A native helper component retrieves external binaries over plain transport layers and executes them directly. The system does not validate cryptographic signatures or check file integrity.

**The assumption that failed:** Defenders assumed that runtime artifact downloads over network channels would be authenticated and cryptographically verified.

**Primitive:** Data gets treated as instructions (seed). Content from an untrusted source is executed or obeyed.

**Ask of any system:** Where can content I control be read as a command?

**Moves:** Read the code the product ships

**How they found it:**

1. The downloader is a separate native helper built from pyxcp/native/Fetch.c. It connects to dl[.]deployreport[.]io on port 8897 over plain HTTP, writes the downloaded content to /tmp/pyxcp-tcg.bin, makes the file executable, and executes it without verifying its authenticity or integrity. ([source](https://socket.dev/blog/pyxcp-compromise): "The downloader is a separate native helper built from pyxcp/native/Fetch.c. It connects to dl[.]deployreport[.]io on port 8897 over plain HTTP, writes the downloaded content to /tmp/pyxcp-tcg.bin, makes the file executable, and executes it without verifying its authenticity or integrity.")

### Abuse of Automated Publishing Workflows via Push Triggers

Continuous integration workflows were configured to publish packages to external registries automatically upon pushing code changes. An unauthorized push successfully triggered valid publishing attestations.

**The assumption that failed:** Maintainers assumed that OIDC-based trusted publishing workflows tied to a repository were inherently safe from malicious code injection.

**Primitive:** Something trusted by default is the way in (seed). A dependency, pipeline, plugin or vendor is trusted without being checked.

**Ask of any system:** What do we run or accept only because of where it came from?

**Moves:** Read the code the product ships

**How they found it:**

1. The repository's publishing workflow was configured to publish packages to PyPI following pushes to either master or develop, using OIDC-based trusted publishing. ([source](https://socket.dev/blog/pyxcp-compromise): "The repository's publishing workflow was configured to publish packages to PyPI following pushes to either master or develop, using OIDC-based trusted publishing.")

### Encoding Secrets to Bypass Workflow Log Masking

Automated scripts encoded sensitive environment secrets using formatting techniques that avoided plain text matching. This allowed sensitive keys to print into execution logs without triggering platform masking filters.

**The assumption that failed:** Platform security architects assumed that string matching algorithms would catch and mask all sensitive variable exposures in logs.

**Primitive:** A secret that proves identity can be read by others (seed). Keys, tokens or cookies end up where the wrong party can copy them.

**Ask of any system:** Where does this secret rest, travel or get logged?

**Moves:** Read the code the product ships

**How they found it:**

1. The collected values were encoded and written to the workflow execution logs, bypassing GitHub's secret masking mechanism. ([source](https://socket.dev/blog/pyxcp-compromise): "The collected values were encoded and written to the workflow execution logs, bypassing GitHub's secret masking mechanism.")

### Read next

- [Gheist campaign](https://www.wiz.io/blog/gheist-attempted-scaled-abuse-of-stolen-github-tokens-stumbles): Details the Gheist campaign and the original GitHub Actions credential-harvesting workflow mechanics.

---

## Research Dossier & Master Thread

### [Verified] The Hidden Mechanic
The supply chain compromise of the PyPI package `pyxcp` involved two main components, namely a launcher compiled into the C++ extension wrapper (`pyxcp/cpp_ext/extension_wrapper.cpp`) that executes automatically on import, and a native downloader (`pyxcp/native/Fetch.c`) that connects via plain HTTP to `dl[.]deployreport[.]io` on port 8897 [0]. Linux distributions contained both components, whereas Windows wheels contained only the launcher, preventing the full execution chain [0]. Furthermore, an OIDC trusted publishing workflow lacking environment approval requirements was abused to publish malicious versions `0.31.1` and `0.31.2` following pushes to `master` or `develop` [0].

### [Verified] Discovery Playbook
- Audit PyPI package releases for unexpected native extensions or wrapper modifications by inspecting source distributions and wheels for hidden background threads or fetch routines [0].
- Inspect GitHub Actions workflow logs and repository commit histories for suspicious short-lived branches, randomized filenames, and repetitive commit messages such as `chore: sync ci irxun2` [0].
- Check environment variables and configurations for kill switches or timing stubs like `PYXCP_TIMING_STUB`, which was used in this campaign to disable the malicious execution chain when set to `0` [0].
- Review GitHub Actions OIDC trusted publishing configurations to ensure strict environment approvals and branch protections are enforced [0].

### [Verified] Cross-Domain Transfer
- **CI/CD Pipelines**: Compromised GitHub repositories can harvest environment-scoped and repository secrets through unauthorized workflow modifications and exfiltrate values via encoded workflow execution logs [0].
- **Cloud Environments**: Attackers requesting OIDC identity tokens with specific federation audiences (such as Azure) can potentially gain unauthorized access to connected cloud environments [0].
- **Release Assets**: Attackers may abuse GitHub release assets to distribute identical Windows executables and malware loaders across unrelated repositories and maintainer accounts [0].
