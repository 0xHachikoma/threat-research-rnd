# Escaping the Lean web editor's sandbox

blog.trailofbits.com · 2026-12-22 · [read original ↗](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/)

---

> **Context:** Multi-tenant web IDE environments often rely on containerization or lightweight sandboxing primitives (like Bubblewrap) to isolate untrusted user execution contexts on shared infrastructure.

> **Mental Model:** Failing to unshare kernel resource namespaces across isolated sessions turns single-tenant sandboxes into shared-memory or shared-queue playgrounds vulnerable to cross-session interaction.

### Key Terms Glossary
- **IPC namespaces:** A kernel abstraction that isolates interprocess communication resources such as POSIX message queues and System V IPC objects between container or sandbox boundaries. Link [ipc_namespaces(7) - Linux manual page](https://man7.org/linux/man-pages/man7/ipc_namespaces.7.html) directly.
- **System V IPC message queues:** A mechanism for passing data between processes using kernel-managed queues identified via numeric keys rather than filesystem paths. Link [proc_sysvipc(5) - Linux manual page](https://man7.org/linux/man-pages/man5/proc_sysvipc.5.html) directly.
- **Sandbox escape:** A security flaw that allows code running inside an isolated execution environment to break out and interact with the host or parallel isolated sessions.
- **Bubblewrap:** An unprivileged sandboxing tool used by applications to restrict containerized process visibility into host and other container resources.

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
> - **Layer mismatch:** File-system or process-level user ID isolation in containers often creates a false sense of security regarding kernel primitives. System V IPC and POSIX message queues bypass traditional filesystem path restrictions because they are identified by numeric keys or identifiers rather than pathnames [ipc_namespaces(7) - Linux manual page](https://man7.org/linux/man-pages/man7/ipc_namespaces.7.html). Even when containers restrict user namespaces, omitting `--unshare-ipc` forces all sandboxed processes to share a common IPC namespace scope with the host or sibling containers, ignoring file permission masks (chmod/chown) for cross-container message reads under specific kernel permission rules (general reasoning, verify).
> - **Human artifact / failure mode:** Enumerating `/proc/sysvipc/msg`, `/proc/sysvipc/sem`, and `/proc/sysvipc/shm` directly exposes active message queues, semaphores, and shared memory segments proc_sysvipc(5) - Linux manual page. For detection engineers, monitoring container runtimes for containerized processes querying these proc paths: or using tools like `ipcs`: serves as a high-fidelity indicator of reconnaissance or lateral message tampering across isolation boundaries.

> **Reader Clarifications:**
>
> * **Q:** As a macOS/Cloud background researcher who doesn't write C/C++, how does a System V message queue bypass standard Linux file permissions (like owner-only read/write) to allow another sandbox session to read messages from it?
>   **A:** A System V message queue bypasses standard file permissions because IPC objects are identified by mechanisms other than filesystem pathnames, such as numeric keys and identifiers as described in [ipc_namespaces(7) - Linux manual page](https://man7.org/linux/man-pages/man7/ipc_namespaces.7.html). The text does not disclose the exact underlying kernel permission check mechanism that allows cross-session reading despite owner-only restrictions. However, the breach occurred because the sandbox launch script omitted the `--unshare-ipc` flag, causing separate sessions to inherit the same shared IPC namespace and access these objects via `msqid` listings in `[proc_sysvipc(5) - Linux manual page](https://man7.org/linux/man-pages/man5/proc_sysvipc.5.html)`.
> * **Q:** What is an IPC namespace in Bubblewrap, and why does omitting `--unshare-ipc` allow processes in separate sandboxes to share the same namespace while their filesystems and user IDs are otherwise isolated?
>   **A:** In Bubblewrap, an IPC namespace isolates certain communication resources, specifically System V IPC objects and POSIX message queues, which are identified by mechanisms other than filesystem pathnames as described in the [`ipc_namespaces(7) - Linux manual page`](https://man7.org/linux/man-pages/man7/ipc_namespaces.7.html). Omitting the `--unshare-ipc` flag causes separate sandboxes to inherit and share the same IPC namespace, allowing them to modify each other's IPC objects and read messages across sessions despite other isolation layers.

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
- **macOS:** While macOS uses containerization frameworks like Endpoint Security and Virtualization, missing resource flags in custom lightweight sandboxes on Linux servers parallel misconfigured sandbox entitlements or overly broad App Sandbox capability keys.
- **AWS / IAM / Cloud:** A missing security boundary configuration is analogous to deploying an S3 bucket or a multi-tenant Lambda execution context where resource policies or execution roles inadvertently overlap across distinct customer identifiers.
- **SaaS / Enterprise Apps:** Failure to isolate runtime contexts mirrors multi-tenant web applications where inadequate tenant ID validation permits horizontal privilege escalation between user sessions.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
cat << 'EOF' > /tmp/lab_demo.py
import os
import sys

# Demonstrate that default Python environment can check for IPC facility limits or simulate key generation patterns
def simulate_ipc_check():
    print(f"Current PID: {os.getpid()}")
    print(f"Current UID: {os.getuid()}, GID: {os.getgid()}")
    
    # Check if sysvipc pseudo-files are accessible (simulating Linux environment checks)
    sysvipc_path = "/proc/sysvipc"
    if os.path.exists(sysvipc_path):
        print(f"Found {sysvipc_path}, inspecting message queues...")
    else:
        print("Standard macOS environment: /proc/sysvipc not present (Linux-specific container feature).")

if __name__ == "__main__":
    simulate_ipc_check()
EOF
python3 /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py
```

---

## Research Dossier & Master Thread

### [Verified] The Hidden Mechanic
In the Lean web editor, sandboxed execution relies on Bubblewrap to establish isolation boundaries [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). However, the configuration omitted the critical `--unshare-ipc` flag [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Without this specific option, sandboxed sessions share an Inter-Process Communication namespace, allowing code running in one user session to read IPC messages created in another user session [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Bubblewrap operates as a construction kit that applies only the policies explicitly requested by the calling application, meaning a sandbox is only as secure as its command-line arguments [[2]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap). Adding `--unshare-ipc` forces a separate IPC namespace per sandbox, closing the cross-session sharing vector [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation).

### [Verified] Discovery Playbook
To check whether local tools or web editors properly isolate IPC namespaces inside Bubblewrap environments, review invocation scripts for missing namespace flags [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Verify namespace isolation behavior by inspecting whether `--unshare-ipc` or comprehensive flags like `--unshare-all` are passed to `bwrap` [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation) [[6]](https://wener.me/notes/devops/container/bubblewrap). For container and sandbox configurations, audit the effective command lines to ensure that process, IPC, and mount boundaries are not implicitly shared with adjacent trust zones [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation) [[2]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap).

### [Verified] Cross-Domain Transfer
The risk of incomplete namespace unsharing extends beyond web editors into multiple technical domains. AI agents and local execution runtimes often wrap Bubblewrap to execute untrusted code or scripts; if wrapper scripts omit IPC or user namespace separation, agents can interact with host or sibling processes [[7]](https://zylos.ai/research/2026-06-26-agent-subprocess-isolation-nested-sandboxing-runtime-adapters) [[8]](https://baeseokjae.github.io/posts/sandbox-bwrap-nix-agent-sandbox-2026). Linux container runtimes and custom containerization builders face similar challenges if default templates fail to isolate system IPC or shared memory primitives [[2]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap). In macOS environments, equivalent isolation relies on sandbox profiles via `sandbox-exec`, which manage resource restrictions differently than Linux namespaces [[3]](https://afjcjsbx.github.io/picoclaw/docs/security/isolation).

### [Verified] Limits & Counter-Evidence
Adding `--unshare-ipc` successfully isolates IPC resources, but it does not validate or secure filesystem, network, or process boundaries independently [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Furthermore, attempting to nest Bubblewrap sandboxes inside unprivileged containers often fails or hits kernel-level restrictions on nested user namespaces, requiring careful architectural separation between outer filesystem isolation and inner policy layers [[7]](https://zylos.ai/research/2026-06-26-agent-subprocess-isolation-nested-sandboxing-runtime-adapters).

### Dossier Sources
[[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation) https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation
[[2]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap) https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap
[[3]](https://afjcjsbx.github.io/picoclaw/docs/security/isolation) https://afjcjsbx.github.io/picoclaw/docs/security/isolation
[[6]](https://wener.me/notes/devops/container/bubblewrap) https://wener.me/notes/devops/container/bubblewrap
[[7]](https://zylos.ai/research/2026-06-26-agent-subprocess-isolation-nested-sandboxing-runtime-adapters) https://zylos.ai/research/2026-06-26-agent-subprocess-isolation-nested-sandboxing-runtime-adapters
[[8]](https://baeseokjae.github.io/posts/sandbox-bwrap-nix-agent-sandbox-2026) https://baeseokjae.github.io/posts/sandbox-bwrap-nix-agent-sandbox-2026

---
## 3. Verified Sources & Further Reading
- **IPC namespaces**: [ipc_namespaces(7) - Linux manual page](https://man7.org/linux/man-pages/man7/ipc_namespaces.7.html)
- **System V IPC message queues**: [proc_sysvipc(5) - Linux manual page](https://man7.org/linux/man-pages/man5/proc_sysvipc.5.html)
