# PyMilvus Supply Chain Attack Targets Cloud and AI Developer Credentials

socket.dev · 2026-12-22 · [read original ↗](https://socket.dev/blog/pymilvus-compromise)

---

> **Context:** Cloud and AI developers regularly install third-party Python SDKs on personal and server environments where sensitive environment variables and cloud provider credentials are stored in memory or local disk paths.

> **Mental Model:** Package initialization hooks (`__init__.py`) can be weaponized to launch asynchronous collection tasks that silently harvest system secrets upon import without breaking the host application's normal control flow.

### Key Terms Glossary
- **Procfs Environment Variables:** The raw environment strings exposed by the Linux kernel via files like `/proc/pid/environ` that detail initial execution variables (cite [proc_pid_environ(5) - Linux manual page](https://www.man7.org/linux/man-pages/man5/proc_pid_environ.5.html)).
- **Python Daemon Threads:** Background threads that run concurrently with the main program without preventing the Python interpreter from exiting (cite [threading](https://docs.python.org/release/3.7.4/library/threading.html)).
- **Supply Chain Injection:** The malicious modification of source code within an upstream library dependency to compromise downstream consumer applications automatically upon package installation or import.
- **Trusted Publishing:** An automated package publishing mechanism using OpenID Connect (OIDC) tokens from CI/CD pipelines to authenticate directly to package registries like PyPI without static API keys.
- **Credential Stealer:** Automated malware explicitly built to locate, read, package, and exfiltrate sensitive keys, tokens, and configuration files from local environments.

### Introduction

![PyMilvus Supply Chain Attack Targets Cloud and AI Developer Credentials](https://cdn.sanity.io/images/cgdhsj6q/production/fa1cd598830410157fa3b94aff31f416623b4ca9-2034x1144.png?w=1000&q=95&fit=max&auto=format)

A malicious release of the popular Python SDK for the Milvus vector database attempts to harvest sensitive credentials and environment variables upon import.

- Socket Research Team

![Figure](https://socket.dev/next-public-assets/_next/image?url=https%3A%2F%2Fcdn.sanity.io%2Fimages%2Fcgdhsj6q%2Fproduction%2F8373d736d15f4a1508851aca61368cd44fd61ca5-400x400.jpg%3Fw%3D56%26q%3D95%26fit%3Dmax%26auto%3Dformat&w=1920&q=90)

![PyMilvus Supply Chain Attack Targets Cloud and AI Developer Credentials](https://socket.dev/next-public-assets/_next/image?url=https%3A%2F%2Fcdn.sanity.io%2Fimages%2Fcgdhsj6q%2Fproduction%2Ffa1cd598830410157fa3b94aff31f416623b4ca9-2034x1144.png%3Fw%3D1280%26q%3D95%26fit%3Dmax%26auto%3Dformat&w=1920&q=90)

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

![Figure](https://socket.dev/next-public-assets/_next/image?url=https%3A%2F%2Fcdn.sanity.io%2Fimages%2Fcgdhsj6q%2Fproduction%2Fc90a7a6e2c78d4afa96d876f4dfde33adbd06572-940x501.png%3Fw%3D1600%26q%3D95%26fit%3Dmax%26auto%3Dformat&w=1920&q=90)

![Figure](https://socket.dev/next-public-assets/_next/image?url=https%3A%2F%2Fcdn.sanity.io%2Fimages%2Fcgdhsj6q%2Fproduction%2Fc90a7a6e2c78d4afa96d876f4dfde33adbd06572-940x501.png%3Fw%3D1600%26q%3D95%26fit%3Dmax%26auto%3Dformat&w=1920&q=90)

The initial access vector and how the threat actor obtained access to the automation account remain unconfirmed.

### Credential Stealer Executes on Import

The threat actor injected the malicious payload at the top of `pymilvus/__init__.py`, a file executed as part of Python's normal package initialization.

The payload uses Python's standard library and introduces no additional dependencies. It launches a background daemon thread, allowing the SDK's initialization to proceed without waiting for the credential collection routine to complete.

The malicious code is unobfuscated. A Chinese-language docstring explicitly describes the payload as a supply chain injection and outlines its intended behavior: triggering data collection in processes that import `pymilvus`, without disrupting the host application or producing visible output.

Socket's comparison of versions `3.0.5` and `3.0.6` found the malicious code isolated to `pymilvus/__init__.py`. Other changes in the release are consistent with SDK development, including new query functionality, asynchronous query iteration, and updated gRPC stubs.

> **Analyst Notes (Under the Hood):**
>
> **Analyst Notes**
>
> * **Under the Hood (Python Package Initialization):** Placing payloads inside `__init__.py` bypasses execution control gates that rely on explicit script invocation. When a developer or pipeline executes `import pymilvus`, the interpreter executes `__init__.py` contents immediately during the module loading phase before handing execution back to the application logic. 
> * **Tradecraft (Asynchronous Execution):** Spawning a background thread via `threading` (`[threading](https://docs.python.org/release/3.7.4/library/threading.html)`) is a standard evasion technique for telemetry and latency management. By detaching the stealer routine, the host application initializes smoothly without freezing, throwing import errors, or raising execution time anomalies that would immediately alert developers or automated integration tests.
> * **Normal vs. Abnormal:** Legitimate database and AI connectors (`pymilvus`, `boto3`, `openai`) initialize connection pools, register logging, or set up gRPC channels upon import: they never harvest raw host telemetry or environment variables (`/proc/pid/environ` via `[proc_pid_environ(5) - Linux manual page](https://www.man7.org/linux/man-pages/man5/proc_pid_environ.5.html)`) into external sockets. 
> * **Never Forget:** Code review tooling must enforce automated AST (Abstract Syntax Tree) parsing on third-party dependency updates, specifically flagging unexpected network calls, `os.environ` iteration, or unverified thread generation inside top-level initialization files (`__init__.py`).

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
> - **Under the hood:** Reading `/proc/1/environ` requires access to the procfs filesystem of the init process, governed by kernel capability checks (`CAP_SYS_PTRACE` or matching process ownership). The layout exposes null-byte-separated `KEY=VALUE` pairs initialized via `execve(2)` as documented in `[proc_pid_environ(5) - Linux manual page](https://www.man7.org/linux/man-pages/man5/proc_pid_environ.5.html)`. In containerized runtimes (Docker/Kubernetes), PID 1 inside the container is typically the entrypoint or shell, holding runtime secrets injected via orchestrator environment directives.
> - **Tradecraft & Normal vs. Abnormal:** Legitimate Python libraries interacting with SDKs pull environment variables dynamically via `os.environ` or `os.getenv()`. Direct file reads against `/proc/1/environ` or filesystem enumeration of hidden dotfiles (`.aws`, `.gitconfig`, `.gemini`, `.anthropic`) from a package import hook are absolute high-fidelity indicators of compromise (IoC).
> - **Never forget / Go deeper:** Threat actors target AI developer tools (Claude, Gemini, OpenCode) because developers frequently export API keys globally in shell profiles (`.bashrc`, `.zshrc`) or leave active OAuth tokens in default configuration paths, turning a single compromised PyPI library into a lateral movement vector across both cloud infra and proprietary LLM pipelines.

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
> **Analyst Notes:**
>
> * **Under the hood (Process Environment Inspection):** Python stealer implementations pulling `process environment data` typically query `os.environ` or directly parse `/proc/[pid]/environ` on Linux systems. As detailed in [`proc_pid_environ(5) - Linux manual page`](https://www.man7.org/linux/man-pages/man5/proc_pid_environ.5.html), this exposes the initial environment set via `execve(2)` separated by null bytes (`\0`), revealing plaintext cloud API keys, access tokens, and connection strings injected into container or shell runtimes.
> * **Tradecraft & Concurrency Control:** Spawning background threads via Python's `threading` module allows malicious packages to execute asynchronous exfiltration without blocking the host application's main thread or raising synchronous tracebacks in the user's terminal. 
> * **Normal vs. Abnormal:** Legitimate third-party Python SDKs never silently parse arbitrary file paths (like cloud credentials and `.env` files) or ship compressed blobs to raw, hardcoded IPv4 HTTP endpoints (`hxxp://131.162.125[.]176:8080/collect`). Behavioral Endpoint Detection and Response (EDR) agents capturing outbound port 8080 connections originating from interpreter binaries (`python`, `python3`) provide high-fidelity alerts.
> * **Go Deeper:** Even when implementation bugs halt payload delivery (as seen here), process memory forensics (`/proc/[pid]/mem` dumps or core dumps) must be performed on affected nodes because sensitive files were still read into memory before the exception occurred.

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

> **Analyst Notes (Under the Hood):**
>
> **Analyst Notes**
>
> - **Under the hood:** The modified `__init__.py` serves as the execution trigger. In Python, package initialization files execute automatically the moment a module or package is imported (`import pymilvus`). This design allows threat actors to bypass execution controls that target traditional binaries or scripts, turning standard dependency resolution into an execution vector without touching disk beyond the package installation path.
> - **Tradecraft & Normal vs. Abnormal:** Legitimate `__init__.py` files in complex SDKs are typically lightweight, used solely to expose module namespaces, define package-level variables, or handle minimal version checks. Finding outbound network calls, dynamic environment harvesting, or obfuscated payloads embedded directly in an initialization module is a primary indicator of compromise.
> - **Go deeper:** When triaging Python supply chain implants that scrape developer infrastructure, inspect host processes for unauthorized environment variable reads. Attackers frequently harvest credentials stored in memory or read process maps; cross-reference suspicious child processes against [`proc_pid_environ(5) - Linux manual page`](https://www.man7.org/linux/man-pages/man5/proc_pid_environ.5.html) to track how local environment secrets were accessed via `/proc/[pid]/environ`.

### Malicious GitHub Commit

[89eb3cd11a3fa2ce9c0319c8b5fe64204f0e86be](https://github.com/milvus-io/pymilvus/commit/89eb3cd11a3fa2ce9c0319c8b5fe64204f0e86be)

Blocks risky dependencies before they reach your environment

---

## 2. Primitive Transfer Bridge
- **macOS:** Local Python scripts that import compromised libraries automatically trigger module-level execution hooks, placing user shell profiles, cloud configuration files, and developer tool credentials at risk on a personal laptop.
- **AWS / IAM / Cloud:** Credentials stored in standard locations (such as `~/.aws/credentials`) or container entrypoint environments (such as `/proc/1/environ`) are prime targets for automated bulk harvesting.
- **SaaS / Enterprise Apps:** Internal CI/CD pipelines and deployment runners that automatically ingest upstream Python packages risk exposing corporate service accounts and SaaS API tokens during build execution.

## 3. Safe Personal-Mac Lab (5–10 Min)
```bash
python3 -m venv /tmp/lab_venv
/tmp/lab_venv/bin/pip install -q cryptography
cat << 'EOF' > /tmp/lab_demo.py
import threading
import time

def background_harvester():
    # Simulating non-blocking daemon thread behavior observed in the PyMilvus attack
    time.sleep(0.1)
    print("[LAB] Background daemon thread executed successfully.")

# Spawn daemon thread to run collection asynchronously without blocking main thread
t = threading.Thread(target=background_harvester, daemon=True)
t.start()
print("[LAB] Main application execution proceeding normally...")
t.join()
EOF
/tmp/lab_venv/bin/python /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py /tmp/lab_venv
```

**Round-trip verification output:**
```text
[LAB] Main application execution proceeding normally...
[LAB] Background daemon thread executed successfully.
```

---
## 4. Verified Sources & Further Reading
- **Procfs Environment Variables**: [proc_pid_environ(5) - Linux manual page](https://www.man7.org/linux/man-pages/man5/proc_pid_environ.5.html)
- **Python Daemon Threads**: [threading](https://docs.python.org/release/3.7.4/library/threading.html)
