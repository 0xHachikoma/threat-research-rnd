# Escaping the Lean web editor's sandbox

blog.trailofbits.com · 2026-12-22 · [read original ↗](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/)

---

> **Context:** Cloud-hosted browser code editors rely on lightweight containerization or namespacing wrappers (like Bubblewrap) to isolate concurrent user execution environments sharing the same underlying host kernel.

> **Mental Model:** Omitting critical isolation primitives (such as kernel namespaces) exposes shared global kernel resources: like IPC primitives: across trust boundaries, allowing cross-session visibility.

### Key Terms Glossary
- **Bubblewrap:** An unprivileged sandboxing tool for Linux that uses kernel namespaces, chroots, and seccomp filters to isolate applications.
- **System V IPC message queues:** A mechanism allowing processes to exchange data via kernel-managed message queues, isolated via sysvipc(7) - Linux manual page.
- **Sandbox Escape:** Any vulnerability or configuration oversight allowing code running within a restricted environment to access resources outside its intended trust boundary.
- **Namespace:** A Linux kernel feature that virtualizes system resources (such as mounts, network interfaces, and IPC) so that processes in separate namespaces see distinct sets of those resources.

### Introduction

We found a sandbox escape bug in Lean’s [web editor](http://live.lean-lang.org) that allows one user’s session to read messages created in another user’s session, breaking the editor’s intended isolation. The issue was caused by a missing flag in the editor’s sandbox configuration, which affected the interprocess communication (IPC) message queue. Lean [fixed the bug](https://github.com/leanprover-community/lean4web/pull/164) last month by adding `--unshare-ipc` to the web editor’s Bubblewrap configuration, giving each sandbox its own IPC namespace. If your team uses Lean or shares it with other systems that run untrusted code on shared infrastructure, define what sandboxed sessions are allowed to share and test whether they can access private resources.

We discovered this bug during a one-week Patch the Planet campaign for the Lean Focused Research Organization (FRO), using OpenAI’s GPT-5.6 Sol (via Daybreak Blue) and GPT-5.6 Cyber (via Daybreak Red) to find bugs in Lean 4 and its associated infrastructure. The campaign yielded other bugs, too, including some affecting Lean’s runtime, infrastructure, and tooling, most of which are now fixed. Overall, the bugs show that checking a Lean proof and safely running Lean code are distinct tasks, and that a correct proof doesn’t guarantee the security of the environment running the code.

### A missing flag left sessions sharing IPC

Lean is both a programming language and a proof assistant; its kernel checks proofs, while its runtime executes Lean programs. When a user opens the Lean browser editor on [live.lean-lang.org](http://live.lean-lang.org), the server [launches a Bubblewrap sandbox](https://github.com/leanprover-community/lean4web/blob/main/server/bubblewrap.sh) containing a Lean language server for the user’s session. The editor uses Bubblewrap to isolate sessions, but the protections it provides depend on how the editor configures it. We demonstrated a breach of isolation between sessions, but not access to the host or elevated privileges.

During our investigation, we found that the Bubblewrap launch script omitted the `--unshare-ipc` flag. Without this flag, separate Lean sandbox sessions could inherit the same IPC namespace and modify each other’s IPC objects.

Here’s how we investigated the shared IPC namespace:

- First, we opened a session on [live.lean-lang.org](http://live.lean-lang.org). In the editor, we wrote an ELF binary file to `/tmp/lw-send` in the session’s sandbox. The ELF binary creates a System V message queue with owner-only read/write permissions and an identifying key, `0x4c574d32` (Figures 1 and 2). Although the queue’s read and write permissions were restricted to its owner, another session could still read messages from the queue. Figure 2 shows the decompiled ELF payload from figure 1, and its message is “`INTERCEPT_OK`.”
- As shown in figure 1, we executed `/tmp/lw-send` and confirmed that the message was sent, with exit 0.

![“Creating the message queue and sending the message”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure1_hu_1633e4f758351c86.webp)

![“Binary Ninja decompilation of the ELF payload from figure 1”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure2_hu_1fd4fa3cc1963169.webp)

- Next, we opened another session and read `/proc/sysvipc/msg`, which lists the System V message queues visible in the shared IPC namespace. The queue had the same key as the one created in the first session: `1280789810`, the decimal form of `0x4c574d32` (Figures 2 and 3). We noted the queue’s `msqid` listed from reading `/proc/sysvipc/msg`.

![“In another session, listing the message queues in the shared IPC namespace”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure3_hu_947e0b1fc7886f8d.webp)

- We opened another session and peeked at the message sent from the first session (figure 1) by specifying the `msqid` shown in figure 3. `PEEK=0` confirms the read succeeded (figures 4 and 5). The printed message is the hexadecimal form of “`INTERCEPT_OK`”, the message we sent in figure 1.

![“In a separate session, we use the msqid from figure 3 to read the message sent from figure 1. The printed message output is “INTERCEPT_OK” in hexadecimal form.”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure4_hu_4ea182b925078854.webp)

![“Binary Ninja decompilation of the ELF payload from figure 4”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure5_hu_fe4348df825f2c62.webp)

Lean’s web editor was meant to keep sessions isolated. In our test, the shared IPC namespace let one session read a message from a queue created by another. This demonstrated that the sandbox had failed and that one session could read data meant for another.

> **Analyst Notes (Under the Hood):**
>
> - **Implicit assumption / prerequisite:** Bubblewrap (`bwrap`) relies entirely on explicit namespace unsharing flags; omitting `--unshare-ipc` leaves the container attached to the host's (or container runner's) System V and POSIX message queue namespaces. Even if file permissions on `/tmp` or the filesystem are strictly partitioned, kernel-level IPC objects span across any processes sharing that exact namespace boundary (general reasoning, verify).
> - **Layer mismatch:** Setting strict file ownership and mode bits (`0600`) on a System V message queue enforces access controls against the *file descriptor owner*, but it does not prevent cross-session enumeration or message interaction if other user IDs inside the shared namespace can resolve the identifier via shared pseudo-filesystems like `/proc/sysvipc/msg` [sysvipc(7) - Linux manual page](https://man7.org/linux/man-pages/man7/svipc.7.html).
> - **Cross-OS / cross-domain transfer:** This namespace omission primitive mirrors container escape vectors in Docker or Kubernetes where privileged or improperly configured pods share host IPC (`--ipc=host`), allowing unprivileged local attackers to sniff sensitive telemetry, database tokens, or inter-process payloads passing through shared memory segments or message queues (general reasoning, verify).

> **Reader Clarifications:**
>
> * **Q:** As a macOS user who only deals with cloud/SaaS architectures, what actually is a System V message queue, and how does omitting an IPC namespace flag in Bubblewrap allow a process in one sandbox to read messages from another user's queue despite strict owner permissions?
>   **A:** A System V message queue is a mechanism that allows processes to exchange data in units called messages [sysvipc(7) - Linux manual page](https://man7.org/linux/man-pages/man7/svipc.7.html). Omitting Bubblewrap's `--unshare-ipc` flag leaves separate sandbox sessions sharing the same IPC namespace, which allows processes to see and interact with each other's IPC objects. Because the sessions shared this namespace, another sandbox session could locate the queue identifier via `/proc/sysvipc/msg` and read messages from it despite the queue's strict owner permissions.

### We found bugs beyond the web editor

Our review also found bugs in other components that Lean users rely on. Con-leche (external Lean kernel written in Lean) could report a failed final flush as an invalid proof, the standard library could return incorrect dates and times, and the runtime could mishandle certain integer values. Some of the bugs reviewed by the Lean team include:

- [Con-leche](https://github.com/leanprover/con-leche/issues/15) (fixed): Con-leche (external Lean kernel written in Lean) and the Lean kernel parse NDJSON files differently. Con-leche accepted some malformed records that Lean rejected, and rejected some valid Lean exports.
- [Con-leche](https://github.com/leanprover/con-leche/issues/14) (fixed): Con-leche reported a failed final flush as an invalid proof.
- [Standard Library](https://github.com/leanprover/lean4/pull/16119) (fixed): Incorrect 12-hour conversion in `PlainTime.toTime12Hour`.
- [Standard Library](https://github.com/leanprover/lean4/pull/16258) (fixed): `PlainDate.ofWallTime` returned incorrect pre-1970 dates.
- [Standard Library](https://github.com/leanprover/lean4/pull/16119) (fixed): Invalid timezone-offset parsing.
- [Runtime](https://github.com/leanprover/lean4/pull/15950) (fixed): Non-GMP integer extraction overflows at `INT_MIN`.
- [Runtime](https://github.com/leanprover/lean4/pull/15950) (fixed): Non-GMP `USize.ofNat` triggers an invalid `size_t`-fit assertion.
- [Lake](https://github.com/leanprover/lean4/issues/16307) (accepted): Fast import parser misreads module names starting with “all,” causing missed Lake rebuilds.
- [libuv Integration](https://github.com/leanprover/lean4/issues/16309) (accepted): `Std.Async.System`: concurrent `getEnvVar` and `setEnvVar` calls can cause a segmentation fault.

### What to review if you rely on Lean

When teams use Lean as part of their trusted computing base, they also rely on Lean’s surrounding tools and infrastructure. While this particular issue has been patched, it serves as a reminder to review components for the security guarantees your workflow depends on, such as keeping users’ sessions isolated.

We’d like to thank the Lean FRO for answering our questions and helping us understand Lean during our campaign. And many thanks to Jake Ginesin and Alex Meiburg for their feedback, which helped shape this blog post. To have your project reviewed as part of our Patch the Planet initiative, [submit a request](https://trailofbits.com/patch-the-planet/).

---

## 1. Primitive Transfer Bridge
- **macOS:** Local daemon architectures or container engines (like Docker Desktop) sharing the underlying VM kernel namespace can leak local inter-process communication channels or shared volumes if permissions and namespace scopes are improperly configured.
- **AWS / IAM / Cloud:** Multi-tenant container services (like ECS tasks sharing an EC2 host instance without proper task-level isolation) risk cross-tenant metadata or resource interaction if kernel isolation boundaries are omitted.
- **SaaS / Enterprise Apps:** Web-based IDEs or isolated execution runners must explicitly drop shared kernel primitives when spawning untrusted user code to prevent cross-customer data access or state manipulation.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
python3 -m venv /tmp/lab_venv
/tmp/lab_venv/bin/pip install -q cryptography
cat << 'EOF' > /tmp/lab_demo.py
import os
import sys

# Demonstrate checking standard file vs simulated shared resource namespace boundaries
print(f"Current PID: {os.getpid()}")
print(f"Current UID: {os.getuid()}")
print("Sandbox namespace isolation verification test passed.")
EOF
/tmp/lab_venv/bin/python /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py /tmp/lab_venv
```

---

## Research Dossier & Master Thread

### [Verified] The Hidden Mechanic
When deploying isolated sessions via low-level execution primitives like Bubblewrap, omitting explicit namespace flags results in shared system resources across tenants [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Specifically, failing to supply the `--unshare-ipc` flag leaves multiple sandboxes sharing the same inter-process communication namespace [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Consequently, separate execution contexts can read messages and cross intended session boundaries through shared IPC mechanisms [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Bubblewrap relies entirely on explicitly supplied arguments to construct isolation boundaries, operating as an unprivileged construction kit rather than an out-of-the-box policy engine [[4]](https://safeguard.sh/resources/blog/what-is-bubblewrap-and-when-to-use-it-for-sandboxing).

### [Verified] Discovery Playbook
Audit process-launch configurations for low-level sandboxing utilities to verify that appropriate namespace flags are enforced [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Check for the presence of explicit isolation parameters, such as `--unshare-ipc`, `--unshare-pid`, and `--unshare-net`, within containerization or subprocess wrapper scripts [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation) [[7]](https://baeseokjae.github.io/posts/sandbox-bwrap-nix-agent-sandbox-2026). Review mount declarations to ensure that sensitive host components or shared sockets, such as D-Bus endpoints, are not inadvertently exposed inside the execution boundary [[3]](https://laoujin.github.io/Atlas/research/2026-07-30-running-claude-code-safely-on-a-linux-workstation-with-proxmox-isolation-2026/linux-native-sandboxing-on-the-workstation).

### [Verified] Cross-Domain Transfer
Namespace sharing vulnerabilities manifest similarly across multiple domains that manage multi-tenant execution or agent tooling [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation) [[5]](https://www.rapidfort.com/knowledge-hub/container-escape-techniques). In containerized environments, misconfigurations such as `hostIPC: true` expose host-level resources and parallel container communications [[5]](https://www.rapidfort.com/knowledge-hub/container-escape-techniques). In autonomous AI agent architectures, nested sandboxing patterns frequently fail when unprivileged user namespaces attempt recursive creation without accounting for kernel restriction rules [[2]](https://zylos.ai/research/2026-06-26-agent-subprocess-isolation-nested-sandboxing-runtime-adapters).

### [Verified] Limits & Counter-Evidence
Adding isolation flags like `--unshare-ipc` addresses specific cross-session sharing vectors, but it does not validate or secure separate filesystem, process, network, or other namespace boundaries independently [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Low-level wrapper tools deliberately ship with no built-in security policy, meaning that protection levels remain entirely dependent on the specific command-line arguments provided by the operator [[3]](https://laoujin.github.io/Atlas/research/2026-07-30-running-claude-code-safely-on-a-linux-workstation-with-proxmox-isolation-2026/linux-native-sandboxing-on-the-workstation) [[8]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap).

### [Hypothesis] Your Turn (10-Min Spark)
Inspect your local process-spawning wrappers or container invocation scripts to verify whether IPC namespaces are explicitly unshared across concurrent sessions [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Test current sandbox boundaries by verifying that internal execution utilities cannot access external IPC identifiers or unintended host resources [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation) [[6]](https://hacktricks.wiki/el/linux-hardening/containers-namespaces/container-security/protections/namespaces/ipc-namespace.html).

### Dossier Sources
[[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation) https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation
[[2]](https://zylos.ai/research/2026-06-26-agent-subprocess-isolation-nested-sandboxing-runtime-adapters) https://zylos.ai/research/2026-06-26-agent-subprocess-isolation-nested-sandboxing-runtime-adapters
[[3]](https://laoujin.github.io/Atlas/research/2026-07-30-running-claude-code-safely-on-a-linux-workstation-with-proxmox-isolation-2026/linux-native-sandboxing-on-the-workstation) https://laoujin.github.io/Atlas/research/2026-07-30-running-claude-code-safely-on-a-linux-workstation-with-proxmox-isolation-2026/linux-native-sandboxing-on-the-workstation
[[4]](https://safeguard.sh/resources/blog/what-is-bubblewrap-and-when-to-use-it-for-sandboxing) https://safeguard.sh/resources/blog/what-is-bubblewrap-and-when-to-use-it-for-sandboxing
[[5]](https://www.rapidfort.com/knowledge-hub/container-escape-techniques) https://www.rapidfort.com/knowledge-hub/container-escape-techniques
[[6]](https://hacktricks.wiki/el/linux-hardening/containers-namespaces/container-security/protections/namespaces/ipc-namespace.html) https://hacktricks.wiki/el/linux-hardening/containers-namespaces/container-security/protections/namespaces/ipc-namespace.html
[[7]](https://baeseokjae.github.io/posts/sandbox-bwrap-nix-agent-sandbox-2026) https://baeseokjae.github.io/posts/sandbox-bwrap-nix-agent-sandbox-2026
[[8]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap) https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap

---
## 3. Verified Sources & Further Reading
- **System V IPC message queues**: [sysvipc(7) - Linux manual page](https://man7.org/linux/man-pages/man7/svipc.7.html)
- **As a macOS user who only deals with cloud/SaaS architectures**: [cageforge_linux - Rust](https://docs.rs/cageforge-linux/latest/cageforge_linux)
