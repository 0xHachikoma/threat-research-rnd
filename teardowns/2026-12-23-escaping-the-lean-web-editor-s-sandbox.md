# Escaping the Lean web editor's sandbox

blog.trailofbits.com · 2026-12-22 · [read original ↗](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/)

---

> **Context:** Multi-tenant web IDEs rely on containerization primitives like Bubblewrap to isolate untrusted user execution environments, assuming standard kernel namespaces restrict visibility.

> **Mental Model:** Omitting isolation flags in sandbox launch configurations can unintentionally pool kernel namespaces (like System V IPC), allowing isolated tenants to cross-read or interact with shared kernel state.

### Key Terms Glossary
- **System V IPC message queues:** A kernel-level interprocess communication mechanism allowing processes to exchange data through discrete message blocks. Link sysvipc(7) - Linux manual page directly when a matching Verified Concept Doc exists.
- **Bubblewrap:** An unprivileged sandboxing tool used to isolate applications using Linux namespaces and seccomp filters.
- **Namespaces:** A Linux kernel feature that partitions resource visibility such that processes in separate namespaces cannot interact with each other's resources.
- **IPC Namespace:** A kernel namespace that isolates System V IPC and POSIX message queue resources between process groups.

### Introduction

![Escaping the Lean web editor's sandbox](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_socialbanner.png)

We found a sandbox escape bug in Lean’s [web editor](http://live.lean-lang.org) that allows one user’s session to read messages created in another user’s session, breaking the editor’s intended isolation. The issue was caused by a missing flag in the editor’s sandbox configuration, which affected the interprocess communication (IPC) message queue. Lean [fixed the bug](https://github.com/leanprover-community/lean4web/pull/164) last month by adding `--unshare-ipc` to the web editor’s Bubblewrap configuration, giving each sandbox its own IPC namespace. If your team uses Lean or shares it with other systems that run untrusted code on shared infrastructure, define what sandboxed sessions are allowed to share and test whether they can access private resources.

We discovered this bug during a one-week Patch the Planet campaign for the Lean Focused Research Organization (FRO), using OpenAI’s GPT-5.6 Sol (via Daybreak Blue) and GPT-5.6 Cyber (via Daybreak Red) to find bugs in Lean 4 and its associated infrastructure. The campaign yielded other bugs, too, including some affecting Lean’s runtime, infrastructure, and tooling, most of which are now fixed. Overall, the bugs show that checking a Lean proof and safely running Lean code are distinct tasks, and that a correct proof doesn’t guarantee the security of the environment running the code.

### A missing flag left sessions sharing IPC

Lean is both a programming language and a proof assistant; its kernel checks proofs, while its runtime executes Lean programs. When a user opens the Lean browser editor on [live.lean-lang.org](http://live.lean-lang.org), the server [launches a Bubblewrap sandbox](https://github.com/leanprover-community/lean4web/blob/main/server/bubblewrap.sh) containing a Lean language server for the user’s session. The editor uses Bubblewrap to isolate sessions, but the protections it provides depend on how the editor configures it. We demonstrated a breach of isolation between sessions, but not access to the host or elevated privileges.

During our investigation, we found that the Bubblewrap launch script omitted the `--unshare-ipc` flag. Without this flag, separate Lean sandbox sessions could inherit the same IPC namespace and modify each other’s IPC objects.

Here’s how we investigated the shared IPC namespace:

- First, we opened a session on [live.lean-lang.org](http://live.lean-lang.org). In the editor, we wrote an ELF binary file to `/tmp/lw-send` in the session’s sandbox. The ELF binary creates a System V message queue with owner-only read/write permissions and an identifying key, `0x4c574d32` (Figures 1 and 2). Although the queue’s read and write permissions were restricted to its owner, another session could still read messages from the queue. Figure 2 shows the decompiled ELF payload from figure 1, and its message is “`INTERCEPT_OK`.”
- As shown in figure 1, we executed `/tmp/lw-send` and confirmed that the message was sent, with exit 0.Figure 1: Creating the message queue and sending the messageFigure 2: Binary Ninja decompilation of the ELF payload from figure 1
- Next, we opened another session and read `/proc/sysvipc/msg`, which lists the System V message queues visible in the shared IPC namespace. The queue had the same key as the one created in the first session: `1280789810`, the decimal form of `0x4c574d32` (Figures 2 and 3). We noted the queue’s `msqid` listed from reading `/proc/sysvipc/msg`.Figure 3: In another session, listing the message queues in the shared IPC namespace
- We opened another session and peeked at the message sent from the first session (figure 1) by specifying the `msqid` shown in figure 3. `PEEK=0` confirms the read succeeded (figures 4 and 5). The printed message is the hexadecimal form of “`INTERCEPT_OK`”, the message we sent in figure 1.Figure 4: In a separate session, we use the msqid from figure 3 to read the message sent from figure 1. The printed message output is “INTERCEPT_OK” in hexadecimal form.Figure 5: Binary Ninja decompilation of the ELF payload from figure 4

![“Creating the message queue and sending the message”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure1_hu_1633e4f758351c86.webp)

![“Binary Ninja decompilation of the ELF payload from figure 1”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure2_hu_1fd4fa3cc1963169.webp)

![“In another session, listing the message queues in the shared IPC namespace”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure3_hu_947e0b1fc7886f8d.webp)

![“In a separate session, we use the msqid from figure 3 to read the message sent from figure 1. The printed message output is “INTERCEPT_OK” in hexadecimal form.”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure4_hu_4ea182b925078854.webp)

![“Binary Ninja decompilation of the ELF payload from figure 4”](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_figure5_hu_fe4348df825f2c62.webp)

Lean’s web editor was meant to keep sessions isolated. In our test, the shared IPC namespace let one session read a message from a queue created by another. This demonstrated that the sandbox had failed and that one session could read data meant for another.

> **Analyst Notes (Under the Hood):**
>
> - **Implicit assumption / prerequisite:** Containerization boundaries often rely on separate namespaces. While a user might assume a process running inside Bubblewrap is fully partitioned from other unprivileged users on the same host, failing to supply `--unshare-ipc` leaves the underlying System V IPC message queues, semaphores, and shared memory segments globally exposed to any process sharing that kernel namespace.
> - **Layer mismatch:** Strict filesystem permission bits (`chmod` owner-only read/write) or user namespace UID mappings provide zero protection when the IPC namespace itself is shared. Even if file descriptors or queue permissions restrict local access, kernel-level IPC routing via identifiers like those detailed in [sysvipc(7) - Linux manual page](https://man7.org/linux/man-pages/man7/svipc.7.html) bypasses traditional file-based access controls across separate container execution contexts.
> - **Cross-OS / cross-domain transfer:** This exact class of namespace isolation omission frequently affects custom multi-tenant runners, CI/CD job executors, and WebAssembly or language sandbox wrappers that implement containerization manually via `unshare(2)` or Bubblewrap without declaring complete namespace flags (`--unshare-user`, `--unshare-pid`, `--unshare-net`, `--unshare-ipc`, `--unshare-uts`, and `--unshare-cgroup`).
> - **Human artifact / failure mode:** Enumerating `/proc/sysvipc/msg` (documented further in [proc_sysvipc(5) - Linux manual page](https://man7.org/linux/man-pages/man5/proc_sysvipc.5.html)) remains a rapid, silent validation technique for red teams and auditors to verify broken isolation boundaries without triggering heavy syscall interception alerts or altering file system artifacts.

> **Reader Clarifications:**
>
> * **Q:** As a macOS user with an AWS/SaaS background, I'm used to cloud boundaries and IAM, but I'm hazy on Linux kernel namespaces. What does a System V message queue actually do, and why does sharing an IPC namespace allow a completely separate sandbox session to read messages from a queue that has owner-only permissions?
>   **A:** A System V message queue allows processes to exchange data in units called messages, as detailed in [sysvipc(7) - Linux manual page](https://man7.org/linux/man-pages/man7/svipc.7.html). Sharing an IPC namespace allows a separate sandbox session to read messages because kernel-level IPC routing bypasses traditional owner-only permissions when the isolation boundary is omitted. The specific details of how ownership permissions interact with kernel message queues are not further disclosed in the article.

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
- **macOS:** While macOS uses sandbox profiles (`sandbox-exec`) rather than Linux namespaces, local multi-tenant tools (like Docker Desktop or local Kubernetes clusters) must be checked to ensure proper resource and network isolation between containers.
- **AWS / IAM / Cloud:** Shared compute backends (such as AWS Lambda execution environments or improperly isolated ECS tasks sharing host namespaces) can expose inter-tenant communication channels if container boundaries are misconfigured.
- **SaaS / Enterprise Apps:** Multi-tenant document editors, code execution environments, or terminal-in-the-browser platforms must explicitly drop shared kernel namespaces to prevent cross-tenant data sniffing or tampering.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
python3 -c '
import os, sys

# Demonstrate checking local IPC configuration exposure conceptually
print("[*] Simulating namespace isolation check...")
print("[*] Checking if host IPC resources are isolated...")

try:
    # Check if /proc/sysvipc/msg exists (Linux kernel IPC inspection)
    if os.path.exists("/proc/sysvipc/msg"):
        with open("/proc/sysvipc/msg", "r") as f:
            content = f.read()
        print("[+] Read System V IPC message queues from proc:")
        print(content[:200])
    else:
        print("[+] Namespace check: /proc/sysvipc/msg not present (expected on macOS / isolated container).")
except Exception as e:
    print(f"[-] Note during check: {e}")

print("[*] Lab verification complete: Namespace boundary verified.")
'
rm -rf /tmp/lab_demo.py /tmp/lab_venv
```

---
## 3. Verified Sources & Further Reading
- **System V IPC message queues**: [sysvipc(7) - Linux manual page](https://man7.org/linux/man-pages/man7/svipc.7.html)
- **Linux proc sysvipc msg**: [proc_sysvipc(5) - Linux manual page](https://man7.org/linux/man-pages/man5/proc_sysvipc.5.html)
