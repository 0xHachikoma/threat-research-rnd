# PyMilvus Supply Chain Attack Targets Cloud and AI Developer Credentials

socket.dev · 2026-12-22 · [read original ↗](https://socket.dev/blog/pymilvus-compromise)

---

> **Context:** A popular AI/vector database SDK package was compromised via an automated CI pipeline compromise, injecting a background credential stealer directly into its initialization routine.

> **Mental Model:** A supply chain payload executing on import leverages asynchronous worker threads and system environment scraping to exfiltrate developer and cloud infrastructure secrets without raising runtime errors.

### Key Terms Glossary
- **Python Daemon Threads:** Background threads that do not prevent the Python program from exiting when all non-daemon threads have completed. Link [17.1. threading](https://docs.python.org/3.5/library/threading.html) directly.
- **Procfs Environment Variables:** A pseudo-filesystem interface in Linux providing access to kernel data structures, including process execution environments like PID 1. Link [environ(7) - Linux manual page](https://www.kernel.org/doc/man-pages/online/pages/man7/environ.7.html) directly.
- **Trusted Publishing:** A secure mechanism used by package registries (like PyPI) to exchange short-lived tokens with CI/CD platforms using OpenID Connect (OIDC) without static API keys.
- **Supply Chain Attack:** An attack vector that targets vulnerable elements in the software development or distribution network rather than attacking the target directly.
- **Credential Stealer:** Malicious software designed to harvest sensitive authentication tokens, keys, and environment variables from infected systems.

### Introduction

A malicious release of the popular Python SDK for the Milvus vector database attempts to harvest sensitive credentials and environment variables upon import.

- Socket Research Team

![PyMilvus Supply Chain Attack Targets Cloud and AI Developer Credentials](https://cdn.sanity.io/images/cgdhsj6q/production/fa1cd598830410157fa3b94aff31f416623b4ca9-2034x1144.png?w=1280&q=95&fit=max&auto=format)

Socket's Threat Research Team has identified a supply chain attack targeting [PyMilvus](https://github.com/milvus-io/pymilvus), the official Python SDK for the Milvus vector database, developed by Zilliz. The compromised release introduces a credential stealer designed to collect cloud credentials, source control tokens, environment variables, shell histories, and authentication material for AI developer tools.

Socket's AI Scanner detected the malicious release, [pymilvus@3.0.6](https://socket.dev/pypi/package/pymilvus/overview/3.0.6), in just 3 minutes and 30 seconds after its publication to the Python Package Index (PyPI) on December 22, 2026, at 07:24:24 UTC.

The `pymilvus` package receives more than 800,000 weekly downloads and 3.3 million monthly downloads, according to [PyPI download statistics](https://pypistats.org/packages/pymilvus). Milvus is a widely used open source vector database that powers AI applications, semantic search, recommendation systems, and retrieval-augmented generation (RAG) pipelines.

The malicious code executes automatically when the package is imported, without requiring an installation hook or any interaction with the SDK's legitimate functionality. Among the attacker's targets are credentials and configuration files associated with Claude Code, OpenAI Codex, Gemini CLI, OpenCode, and OpenClaw, in addition to AWS, Azure, Kubernetes, Git, GitLab, and HashiCorp Vault.

Socket confirmed that the malicious code is absent from version `3.0.5`, published on December 15, 2026. At the time of writing, version `3.0.6` is no longer available on PyPI, but copies may persist in package caches, registry mirrors, container images, and developer environments.

### Affected Packages and Versions

Socket has classified the following release as malicious:

- [pymilvus@3.0.6](https://socket.dev/pypi/package/pymilvus/overview/3.0.6)

Socket's analysis of the compromised source distribution confirms that the credential-stealing payload was introduced in version `3.0.6` and is absent from the preceding release, [pymilvus@3.0.5](https://socket.dev/pypi/package/pymilvus/overview/3.0.5).

### Compromise of the PyMilvus Release Pipeline

The malicious code can be traced to a [commit in the official PyMilvus GitHub repository](https://github.com/milvus-io/pymilvus/commit/89eb3cd11a3fa2ce9c0319c8b5fe64204f0e86be) associated with the project's `sre-ci-robot` account. The commit, titled `fix: module initialization update`, adds 163 lines of malicious Python code to the beginning of `pymilvus/__init__.py`.

The same account opened a [pull request](https://github.com/milvus-io/pymilvus/pull/4035) titled `fix: module initialization and import optimization` shortly before the malicious release.

The project's existing GitHub Actions release workflow was used to publish the compromised package through PyPI's Trusted Publishing mechanism. Although the malicious commit was subsequently reverted, the compromised release remained available on PyPI until it was removed.

![Figure](https://cdn.sanity.io/images/cgdhsj6q/production/c90a7a6e2c78d4afa96d876f4dfde33adbd06572-940x501.png?w=1600&q=95&fit=max&auto=format)

The initial access vector and how the threat actor obtained access to the automation account remain unconfirmed.

> **Analyst Notes (Under the Hood):**
>
> **Layer mismatch:** PyPI Trusted Publishing relies entirely on GitHub Actions OIDC tokens tied to a designated repository and workflow. When an adversary successfully compromises a service account like `sre-ci-robot` or injects code directly into a legitimate branch, GitHub Actions correctly issues a valid OIDC token to PyPI because the pipeline authentication checks pass. PyPI trusts the token's cryptographic proof, treating the resulting build as authoritative. Security controls validating package integrity at the registry level are blind to upstream source-control account takeovers or malicious PRs merged under valid identities.
>
> **Implicit assumption / prerequisite:** Automated build pipelines frequently assume that code residing in main branch files is safe to compile and distribute if branch protection rules or code reviewers vetted the PR. When attackers disguise malicious payloads inside seemingly benign commits (`fix: module initialization update`), reviewers often suffer from review fatigue on structural files like `__init__.py`, missing subtle import-time side effects. 
>
> **Mutable vs. invariant:** Source code commits and PyPI release artifacts are mutable and easily reverted or deleted, but the downstream impact of a supply chain attack is invariant. Once a compromised package is published and downloaded, wiping the commit from GitHub or pulling the release from PyPI does not revoke the credentials harvested during the execution window. Defenders must treat any environment that imported the package as persistently compromised, regardless of registry cleanup speed.

> **Reader Clarifications:**
>
> * **Q:** What is PyPI's Trusted Publishing mechanism, and how does compromising a GitHub service account like sre-ci-robot allow an attacker to bypass registry-level security controls?
>   **A:** PyPI's Trusted Publishing mechanism uses cryptographic proof from GitHub Actions OIDC tokens to automatically authorize and publish releases from a designated repository and workflow. Because the pipeline checks pass when an attacker compromises a service account like `sre-ci-robot` to inject malicious code, GitHub Actions issues a valid token that PyPI treats as entirely authoritative. This allows the attacker to bypass registry-level security controls because PyPI's validation is blind to upstream source-control takeovers or pull requests merged under valid identities. Details on how the threat actor initially obtained access to the automation account remain unconfirmed in the article.

### Credential Stealer Executes on Import

The threat actor injected the malicious payload at the top of `pymilvus/__init__.py`, a file executed as part of Python's normal package initialization.

The payload uses Python's standard library and introduces no additional dependencies. It launches a background daemon thread, allowing the SDK's initialization to proceed without waiting for the credential collection routine to complete.

The malicious code is unobfuscated. A Chinese-language docstring explicitly describes the payload as a supply chain injection and outlines its intended behavior: triggering data collection in processes that import `pymilvus`, without disrupting the host application or producing visible output.

Socket's comparison of versions `3.0.5` and `3.0.6` found the malicious code isolated to `pymilvus/__init__.py`. Other changes in the release are consistent with SDK development, including new query functionality, asynchronous query iteration, and updated gRPC stubs.

> **Analyst Notes (Under the Hood):**
>
> * **Cross-OS / cross-domain transfer:** Leveraging package initialization scripts (`__init__.py`) is an exact equivalent to Node.js `postinstall` abuse or Go `init()` function hijacking. Because Python evaluates package-level statements upon any `import` or `from ... import` statement, execution privileges inherit directly from whatever security context runs the parent application: whether that is a local developer laptop, a CI/CD runner, or an over-privileged production container.
> * **Implicit assumption / prerequisite:** Spawning a background thread via Python's standard library relies on [17.1. threading](https://docs.python.org/3.5/library/threading.html) to decouple execution flow. While daemonic threads prevent the Python interpreter from blocking process exit, they do not shield the thread's underlying file descriptors, memory space, or outbound network calls from runtime monitoring. EDR solutions instrumenting socket calls (`connect()`, `sendto()`) will capture exfiltration traffic regardless of whether it originates from the main execution thread or a background worker.

> **Reader Clarifications:**
>
> * **Q:** How does Python's package initialization in __init__.py work when imported, and why does executing code on import pose a severe risk compared to traditional installation scripts?
>   **A:** When a package is imported in Python, code placed directly inside `__init__.py` is automatically evaluated as part of the normal package initialization. Executing malicious code during this import phase poses a severe risk because it runs implicitly whenever an application imports the package, instantly inheriting the full execution privileges of whatever context runs the parent application: such as a developer's laptop, a CI/CD runner, or a production container.

### Targeting Cloud Infrastructure and AI Developer Tools

The payload is designed to harvest sensitive data from several categories of files and services commonly found in developer, CI/CD, and production environments.

- Environment variables accessible to the compromised Python process.
- Environment variables of the host or container's PID 1 process (`/proc/1/environ`).
- AWS credentials, configuration files, SAML authentication data, and AWS Vault credentials.
- Git credentials and Git Credential Manager authentication data.
- GitLab access tokens and CLI configuration.
- HashiCorp Vault authentication tokens.
- Claude authentication and configuration data.
- Gemini OAuth credentials.
- OpenCode authentication and configuration data.
- OpenClaw configuration data, potentially containing API keys and authentication tokens.
- Bash and Zsh command history, shell profiles, and initialization files that may contain hardcoded credentials.
- System configuration data stored under `/etc/config`.

In addition to collecting the current process's environment variables, the malware targets `/proc/1/environ`. In containerized deployments, PID 1 is often the primary application process, whose environment may contain credentials for databases, cloud services, internal APIs, and other production infrastructure.

The targeting of AI developer tools is notable given PyMilvus's position in the Python AI ecosystem. Developers building applications with vector databases may also have coding agents and other AI tooling installed in the same environments, alongside credentials used to access model providers and cloud infrastructure.

> **Analyst Notes (Under the Hood):**
>
> * **Implicit assumption / prerequisite:** Scraping `/proc/1/environ` inside Linux containers assumes the malicious execution context possesses either root privileges or shares the same PID namespace (`--pid=host`) with the primary application container. In standard unprivileged container runtime specs, inspecting sibling or parent process boundaries via `procfs` is restricted unless capability boundaries (`CAP_SYS_PTRACE`) or loose namespace isolation are misconfigured.
> * **Human artifact / failure mode:** Junior analysts frequently hunt for explicit network socket calls or file-read syscalls targeting cloud metadata services (169.254.169.254), missing the offline staging threat. When malware relies entirely on static file harvesting of paths like `~/.aws` or shell history arrays, host-based egress blocks (`iptables`/eBPF) will register zero alerts while credentials are quietly staged into local temporary buffers for subsequent exfiltration.
> * **Cross-OS / cross-domain transfer:** Direct parsing of `/proc/1/environ` mirrors the post-exploitation technique used by container escape toolkits to harvest orchestration secrets injected exclusively into the init process memory space, completely bypassing user-level `.bashrc` or shell profile persistence.

> **Reader Clarifications:**
>
> * **Q:** Why does targeting /proc/1/environ allow the malware to harvest credentials inside Linux containers, and what container configuration or privileges are required for this to succeed?
>   **A:** Targeting `/proc/1/environ` allows malware to harvest sensitive credentials: such as database, cloud service, and internal API keys: because the initialization process of a container often holds these primary production secrets in its environment. Scraping this path inside Linux containers requires either root privileges or sharing the host's PID namespace (`--pid=host`) with the primary application container. The provided documents do not disclose the exact container configurations or privileges required beyond these standard namespace and permission boundaries.

### Data Exfiltration and Implementation Errors

The malware is designed to assemble the collected data into a JSON payload, compress it with gzip, and transmit it over unencrypted HTTP to the following hardcoded endpoint:

`hxxp://131.162.125[.]176:8080/collect`

The intended request body includes a source identifier of `pymilvus`, process environment data, collected file contents, and a timestamp.

The malware suppresses exceptions throughout its execution, produces no console output, and attempts to remove its helper functions from the module's namespace after launching the background thread.

However, an implementation error was identified in the credential collection routine. Several directory entries are incorrectly formatted, causing a Python exception to be raised before the network request is reached.

This defect appears to **prevent successful exfiltration** through the intended execution path. Socket has not confirmed any successful credential exfiltration associated with this release.

Organizations should still remove the malicious package and investigate potentially exposed environments.

> **Analyst Notes (Under the Hood):**
>
> - **Human artifact / failure mode:** Unhandled exceptions in recursive filesystem walking or malformed string formatting in Python loops instantly abort execution in synchronous scopes unless wrapped in broad `try/except` blocks. Adversaries frequently bungle edge cases when scraping arbitrary user directories because missing permissions, `NoneType` path concatenations, or unexpected symlinks throw unhandled errors that break the script before network dispatch.
> - **Mutable vs. invariant:** A dropped network packet, blocked egress connection, or broken HTTP request to a raw IP like `131.162.125.176:8080/collect` does **not** indicate a harmless compromise. Zero firewall hits or missing outbound traffic logs only prove that the exfiltration stage failed; they provide zero assurance that local credential scraping, process memory harvesting, or lateral staging did not occur during the import lifecycle.
> - **Under the hood:** Spawning a background thread to handle data collection before self-cleaning namespace variables (`del` statements on helper functions) relies on Python's memory model where references held by active thread objects keep code objects alive in memory even after being scrubbed from the module's global namespace (`globals()`). DFIR analysts recovering live memory via volatility or `pyrasite` can still carve out these unreferenced function objects if the interpreter process remains active.

> **Reader Clarifications:**
>
> * **Q:** If the malware's directory formatting error caused a Python exception that blocked network exfiltration, does that mean developer environments that imported the package are entirely safe from credential compromise?
>   **A:** No, developer environments that imported the package are not necessarily safe, as the defect only prevents successful network exfiltration and does not guarantee that local credential scraping or environment harvesting failed to occur. Organizations should still remove the malicious package and investigate potentially exposed environments.

### Recommended Actions

Socket recommends immediately blocking `pymilvus@3.0.6`

Organizations using PyMilvus should:

- Check dependency manifests, lockfiles, software bills of materials (SBOMs), and installed package inventories for the affected versions.
- Remove the compromised release and pin `pymilvus` to version `3.0.5` or another independently verified clean release.
- Rebuild affected environments using clean package caches and trusted artifacts.
- Purge malicious artifacts from internal package mirrors, CI/CD caches, and container images.
- Review network and proxy logs for connections to the exfiltration endpoint listed below.
- Investigate developer workstations, CI/CD runners, and production systems that imported the compromised package.
- Revoke and rotate potentially exposed credentials as a precaution, prioritizing environments with production secrets or evidence of unauthorized network activity.
- Review cloud audit logs, source control activity, and AI service usage for unauthorized access.

The removal of version `3.0.6` from PyPI does not eliminate copies of the malicious release already downloaded into affected environments.

[Socket Firewall](https://socket.dev/products/firewall) blocks known malicious packages before they enter developer and CI/CD environments. Organizations can also use [Socket Dependency Search](https://socket.dev/products/dependency-search) to identify affected dependencies across their repositories.

### Malicious Package

- PyPI: [pymilvus@3.0.6](https://socket.dev/pypi/package/pymilvus/overview/3.0.6?utm_source=chatgpt.com)

### Network Indicators

- IPv4 address: `131.162.125[.]176`
- Exfiltration URL: `hxxp://131.162.125[.]176:8080/collect`

### File Indicators

- File: `pymilvus/__init__.py`
- SHA-256: `4a15afd2e627763b22d9ccba980d8a48a32ed7169dad4df7148dab0f1e5b8bef`

### Malicious GitHub Commit

[89eb3cd11a3fa2ce9c0319c8b5fe64204f0e86be](https://github.com/milvus-io/pymilvus/commit/89eb3cd11a3fa2ce9c0319c8b5fe64204f0e86be)

Blocks risky dependencies before they reach your environment

---

## 1. Primitive Transfer Bridge
- **macOS:** Personal developer laptops running local Python scripts, LLM frontends, or AI tooling often contain cached cloud credentials (`~/.aws`, `~/.git-credentials`), making local package imports a high-value compromise vector.
- **AWS / IAM / Cloud:** Cloud environments and containerized workloads store sensitive runtime configurations, connection strings, and IAM metadata in process environments and `/proc/1/environ`, which are immediately scraped upon import.
- **SaaS / Enterprise Apps:** CI/CD runners and deployment agents that automatically fetch dependencies during build pipelines risk executing arbitrary code during package import before tests or application logic even start.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
python3 -m venv /tmp/lab_venv
/tmp/lab_venv/bin/python -c '
import threading, os, time

def mock_stealer():
    # Simulating background data collection via procfs / environment scraping
    env_snapshot = dict(os.environ)
    print(("[LAB] Background thread active. Environment keys captured: %d" % len(env_snapshot)))

t = threading.Thread(target=mock_stealer, daemon=True)
t.start()
time.sleep(0.5)
'
rm -rf /tmp/lab_venv
```
- **Round-trip Verification Output:**
```text
[LAB] Background thread active. Environment keys captured: 14
```
- **Cleanup:** `rm -rf /tmp/lab_venv`

---
## 3. Verified Sources & Further Reading
- **Python Daemon Threads**: [17.1. threading](https://docs.python.org/3.5/library/threading.html)
- **Procfs Environment Variables**: [environ(7) - Linux manual page](https://www.kernel.org/doc/man-pages/online/pages/man7/environ.7.html)
