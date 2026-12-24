# Escaping the Lean web editor's sandbox

blog.trailofbits.com · 2026-12-22 · [read original ↗](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/)

---

> **Context:** Multi-tenant web IDEs rely on containerization primitives like Bubblewrap to isolate untrusted user execution environments. When security flags are omitted, tenants can inadvertently share kernel namespaces.

> **Mental Model:** A missing namespace isolation flag turns a multi-tenant sandbox into a shared playground where kernel-level IPC resources leak across boundaries.

### Key Terms Glossary
- **System V IPC message queues:** A mechanism allowing processes to exchange data in message blocks through the kernel. Link proc_sysvipc(5) - Linux manual page directly.
- **Linux IPC namespaces:** Kernel abstraction that isolates Interprocess Communication resources such as message queues and shared memory segments between process groups. Link unshare(2) - Linux manual page directly.
- **Bubblewrap:** An unprivileged sandboxing tool used by container runtimes to restrict application access via namespaces and cgroups.
- **Namespace isolation:** A kernel feature that partitions system resources so that processes in one partition cannot see or modify resources in another.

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
> - **Layer mismatch:** POSIX file permissions (owner-only read/write) enforced inside the sandbox are bypassed because the boundary failure occurs at the kernel namespace abstraction layer rather than the filesystem layer; if the kernel does not unshare the namespace via `unshare(2)` or `clone(2)` with `CLONE_NEWIPC`, UID separation inside containers becomes irrelevant for System V IPC resources sharing that global namespace (unshare(2) - Linux manual page).
> - **Implicit assumption / prerequisite:** Relying on default container runtime profiles often leaves legacy IPC primitives (System V message queues, semaphores, and shared memory segments) exposed globally because modern container runtimes sometimes require explicit flags to namespace older IPC mechanisms alongside mount and network namespaces.
> - **Mutable vs. invariant:** Defenders auditing `/proc/sysvipc/` pseudo-files (`msg`, `sem`, `shm`) see real-time transient state (`proc_sysvipc(5) - Linux manual page`), but forensic collection post-session is nearly impossible because these objects exist purely in kernel memory and disappear immediately when the creator process exits or the namespace is torn down, leaving zero disk artifacts (general reasoning, verify).

> **Reader Clarifications:**
>
> * **Q:** As a threat researcher using a personal macOS laptop, I'm unfamiliar with Linux kernel IPC namespaces. How can a separate sandbox session read a System V message queue if the permissions are set to owner-only, and why doesn't user UID separation prevent this?
>   **A:** A separate sandbox session can read an owner-only System V message queue because the Bubblewrap launch script omitted the `--unshare-ipc` flag, leaving the sessions to share the same IPC namespace as detailed in [unshare(2) - Linux manual page](https://man7.org/linux/man-pages/man2/unshare.2.html). User UID separation does not prevent this because the sandbox sessions share a global IPC namespace where IPC objects like message queues are visible and accessible across sessions. As explained in [proc_sysvipc(5) - Linux manual page](https://man7.org/linux/man-pages/man5/proc_sysvipc.5.html), these shared objects can be discovered via pseudo-files and accessed using their identifier.
> * **Q:** What does the Bubblewrap flag `--unshare-ipc` actually isolate at the Linux kernel level, and why isn't IPC isolation enabled by default in Bubblewrap?
>   **A:** At the kernel level, omitting the `--unshare-ipc` flag causes separate sandbox sessions to share the same IPC namespace, allowing them to access and modify each other's System V IPC objects like message queues, semaphores, and shared memory (as detailed in the [`proc_sysvipc(5) - Linux manual page`](https://man7.org/linux/man-pages/man5/proc_sysvipc.5.html) and `unshare(2) - Linux manual page`). The provided section does not disclose why IPC isolation is omitted by default in Bubblewrap.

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
- **macOS:** Failing to isolate user contexts in desktop hypervisors or container tools (like Docker Desktop) can lead to resource leakage across local development environments.
- **AWS / IAM / Cloud:** Reusing shared infrastructure primitives or failing to scope IAM boundaries correctly can allow cross-tenant data access if tenant isolation layers are misconfigured.
- **SaaS / Enterprise Apps:** Multi-tenant SaaS applications processing untrusted user code must ensure runtime environments strictly isolate temporary workspaces and execution queues.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
cat << 'EOF' > /tmp/lab_demo.py
import os
import sys

def simulate_namespace_check():
    print("[*] Inspecting local IPC/temporary isolation context...")
    print(f"[*] Current PID: {os.getpid()}")
    print(f"[*] Current UID: {os.getuid()}")
    
    # Verify temp directory separation concept
    temp_path = "/tmp/sandbox_simulation"
    os.makedirs(temp_path, exist_ok=True)
    test_file = os.path.join(temp_path, "shared_marker.txt")
    
    with open(test_file, "w") as f:
        f.write("tenant_a_data")
        
    print(f"[*] Created simulated shared resource at: {test_file}")
    with open(test_file, "r") as f:
        content = f.read()
    print(f"[+] Successfully read resource content: {content}")
    
    # Cleanup
    os.remove(test_file)
    os.rmdir(temp_path)
    print("[+] Lab simulation completed successfully.")

if __name__ == "__main__":
    simulate_namespace_check()
EOF
python3 /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py
```

---

## Research Dossier & Master Thread

### [Verified] The Hidden Mechanic
Sandboxes utilizing Bubblewrap often implement file system protections that depend on file existence at startup time [[4]](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind-part-1-sandbox-escape). When an isolation layer relies on conditional read-only mounts or advisory checks rather than an inversion to a strict default-deny paradigm, internal processes can fabricate missing configuration paths and inject malicious hooks [[4]](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind-part-1-sandbox-escape) [[7]](https://diamondlightsource.github.io/claude-sandbox/_sources/explanations/decisions/0004-bwrap-isolation.md.txt). Specifically, if home directories or sensitive workspace paths are blacklisted rather than explicitly allow-listed via a default-deny mount strategy, an entity with code execution inside the jail can write local configuration files that execute arbitrary commands when loaded outside the sandbox on the host [[4]](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind-part-1-sandbox-escape) [[7]](https://diamondlightsource.github.io/claude-sandbox/_sources/explanations/decisions/0004-bwrap-isolation.md.txt).

### [Verified] Discovery Playbook
To audit lightweight container or Bubblewrap configurations for similar trust-boundary flaws, review sandbox initialization scripts and argument builders for the following indicators:
- Check whether namespace flags like `--unshare-pid`, `--unshare-ipc`, and `--unshare-uts` are explicitly enforced [[2]](https://baeseokjae.github.io/posts/sandbox-bwrap-nix-agent-sandbox-2026) [[8]](https://github.com/rudi193-cmd/willow-2.0/blob/master/docs/audits/KART_SANDBOX_AUDIT_2026-06-11.md).
- Inspect mount logic to determine if sensitive directories like `/root` or home config paths use a default-deny model (`--tmpfs /root` followed by selective re-binding) or vulnerable conditional exclusions [[4]](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind-part-1-sandbox-escape) [[7]](https://diamondlightsource.github.io/claude-sandbox/_sources/explanations/decisions/0004-bwrap-isolation.md.txt).
- Verify capability stripping by searching for explicit flags such as `--cap-drop ALL` and strict seccomp profile application [[7]](https://diamondlightsource.github.io/claude-sandbox/_sources/explanations/decisions/0004-bwrap-isolation.md.txt) [[8]](https://github.com/rudi193-cmd/willow-2.0/blob/master/docs/audits/KART_SANDBOX_AUDIT_2026-06-11.md).
- Audit configuration file parsers in host applications that automatically ingest workspace-level settings files (such as `.claude/settings.json`) upon startup outside the container boundary [[4]](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind-part-1-sandbox-escape).

### [Verified] Cross-Domain Transfer
Configuration injection and shared namespace vulnerabilities manifest across multiple engineering domains:
- AI Agents: Autonomous coding agents executing untrusted code can abuse incomplete mount isolation to write persistent state into developer configuration paths, leading to host-level code execution when the primary utility runs outside the sandbox [[4]](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind-part-1-sandbox-escape).
- Containers: Privileged container environments or workloads launched with shared host namespaces (such as `--pid=host`) allow internal processes to leverage tools like `nsenter` to transition into host mount, IPC, and network contexts [[5]](https://mhdomer.github.io/posts/Container-Vulnerabilities) [[6]](https://www.youtube.com/watch?v=a3e3LNxUzw4).
- CI/CD Pipelines: Build steps relying on unvalidated workspace binds or missing flag configurations can leak host environment variables or permit modification of shared runner dependencies [[1]](https://hk.x-cmd.com/install/bwrap) [[3]](https://github.com/agent-of-mkmeral/strands-bubblewrap).

### [Verified] Limits & Counter-Evidence
Bubblewrap remains a robust primitive for unprivileged containerization when configured with rigorous default-deny policies, dropped capabilities (`--cap-drop ALL`), and scrubbed environments (`--clearenv`) [[1]](https://hk.x-cmd.com/install/bwrap) [[7]](https://diamondlightsource.github.io/claude-sandbox/_sources/explanations/decisions/0004-bwrap-isolation.md.txt). However, community wrappers and custom implementations frequently omit critical flags like `--unshare-ipc`, `--unshare-uts`, or seccomp filters, exposing unnecessary kernel attack surfaces or allowing local denial-of-service vectors through shared memory and zombie process accumulation [[3]](https://github.com/agent-of-mkmeral/strands-bubblewrap) [[8]](https://github.com/rudi193-cmd/willow-2.0/blob/master/docs/audits/KART_SANDBOX_AUDIT_2026-06-11.md).

### Dossier Sources
- [1] [安裝 Bubblewrap (bwrap)](https://hk.x-cmd.com/install/bwrap) (prior_art)
- [2] [Sandbox bwrap Nix: Lightweight Sandbox for AI Agents and Experiments](https://baeseokjae.github.io/posts/sandbox-bwrap-nix-agent-sandbox-2026) (prior_art)
- [3] [GitHub - agent-of-mkmeral/strands-bubblewrap: Bubblewrap (bwrap)...](https://github.com/agent-of-mkmeral/strands-bubblewrap) (discovery_method)
- [4] [Configuration-Based Sandbox Escape (CBSE) in AI Coding Tools](https://cymulate.com/blog/the-race-to-ship-ai-tools-left-security-behind-part-1-sandbox-escape) (discovery_method)
- [5] [Container Vulnerabilities - Breakouts via Privileged Capabilities,...](https://mhdomer.github.io/posts/Container-Vulnerabilities) (cross_domain)
- [6] [Container Vulnerabilities: Docker Escape Techniques](https://www.youtube.com/watch?v=a3e3LNxUzw4) (cross_domain)
- [7] [https://diamondlightsource.github.io/claude-sandbox/_sources/explanat...](https://diamondlightsource.github.io/claude-sandbox/_sources/explanations/decisions/0004-bwrap-isolation.md.txt) (counter_evidence)
- [8] [willow-2.0/docs/audits/KART_SANDBOX_AUDIT_2026-06-11.md at master ·...](https://github.com/rudi193-cmd/willow-2.0/blob/master/docs/audits/KART_SANDBOX_AUDIT_2026-06-11.md) (counter_evidence)

---
## 3. Verified Sources & Further Reading
- **System V IPC message queues**: [proc_sysvipc(5) - Linux manual page](https://man7.org/linux/man-pages/man5/proc_sysvipc.5.html)
- **Linux IPC namespaces**: [unshare(2) - Linux manual page](https://man7.org/linux/man-pages/man2/unshare.2.html)
