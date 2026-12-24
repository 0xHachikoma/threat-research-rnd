# Escaping the Lean web editor's sandbox

blog.trailofbits.com · 2026-12-22 · [read original ↗](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/)

---

> **Context:** Cloud-based browser code editors leverage containerization primitives like Bubblewrap to isolate concurrent user sessions running untrusted execution loops.

> **Mental Model:** Failing to unshare a specific Linux kernel namespace across containers collapses multi-tenant isolation boundaries into a shared communication channel.

### Key Terms Glossary
- **Bubblewrap:** An unprivileged sandboxing tool for Linux that uses kernel namespaces, cgroups, and seccomp filters to isolate applications.
- **IPC Namespace:** A Linux kernel isolation feature that separates System V IPC and POSIX message queues between process groups.
- **Sandbox Escape:** A vulnerability or configuration flaw that allows code executing inside a restricted environment to access resources or execute actions outside its intended boundary.
- **System V IPC:** An older mechanism for inter-process communication in Unix-like systems, including message queues, shared memory, and semaphores.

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
> - **Implicit assumption / prerequisite:** Bubblewrap (`bwrap`) relies heavily on individual namespace flags (`--unshare-user`, `--unshare-pid`, `--unshare-net`, `--unshare-ipc`, etc.) to replicate container-like isolation. Omitting `--unshare-ipc` leaves the System V IPC and POSIX message queue namespaces mapped directly to the parent mount or shared across unprivileged sibling invocations sharing the same container root, bypassing kernel-enforced process boundaries for inter-process communication primitives (general reasoning, verify).
> - **Under the hood:** System V IPC objects (message queues, shared memory segments, and semaphores) are globally scoped within an IPC namespace. Even when file permissions or object-level ownership restrict access (`owner-only read/write`), the kernel permits any process residing inside the *same* IPC namespace to attach to or query those objects via identifiers like keys and `msqid` if namespace isolation wasn't triggered at clone/unshare time (general reasoning, verify).
> - **Human artifact / failure mode:** Hardcoded magic keys (such as `0x4c574d32`) or predictable resource names used in exploit proofs-of-concept leave distinct, queryable footprints in `/proc/sysvipc/*`. Defenders hunting multi-tenant container escapes can monitor for unauthorized cross-session object creation or unexpected IPC keys surfacing across ephemeral execution boundaries.

> **Reader Clarifications:**
>
> * **Q:** As a cloud/SaaS researcher who isn't deep into Linux kernel namespaces, how does sharing a System V message queue IPC namespace let another unprivileged container session read messages from a queue that has owner-only permissions?
>   **A:** When a Bubblewrap sandbox launch script omits the `--unshare-ipc` flag, separate sessions inherit the same System V IPC namespace instead of being properly isolated. Because System V IPC objects are scoped globally within an IPC namespace, any process inside that shared namespace can query and read messages from the queue using identifiers like keys and `msqid`, regardless of the queue's owner-only permissions.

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
- **macOS:** Local container engines or virtualization tools (like Docker Desktop or Lima) can inadvertently share host networking, IPC, or volume mounts if namespace/isolation boundaries are misconfigured.
- **AWS / IAM / Cloud:** Shared compute environments, such as multi-tenant Lambda execution sandboxes or container microservices, rely on strict namespace isolation to prevent cross-tenant data access if orchestration flags are omitted.
- **SaaS / Enterprise Apps:** Collaborative platforms running untrusted user scripts or parser code must ensure complete tenant separation at the process and resource namespace level to prevent state or message leakage.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
cat << 'EOF' > /tmp/lab_demo.py
import os
import sys

# Demonstrate checking local namespace or IPC resource exposure behavior via python
def check_ipc_visibility():
    ipc_path = "/proc/sys/kernel/msgmax"
    if os.path.exists(ipc_path):
        with open(ipc_path, "r") as f:
            print(f"System IPC message max limit readable: {f.read().strip()}")
    else:
        print("Procfs IPC entry not exposed in this environment.")

if __name__ == "__main__":
    check_ipc_visibility()
EOF
python3 /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py
```

---

## Research Dossier & Master Thread

### [Verified] The Hidden Mechanic
Low-level sandbox constructors can inadvertently share inter-process communication namespaces across distinct tenants if security flags like `--unshare-ipc` are omitted during initialization [[1]](https://sqlite.org/forum/forumpost/1ff1afdef3cbe892?raw=) [[2]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap). Without strict isolation of System V IPC and POSIX message queues, separate application instances or browser sandbox sessions can interact through shared communication channels [[1]](https://sqlite.org/forum/forumpost/1ff1afdef3cbe892?raw=) [[2]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap).

### [Verified] Discovery Playbook
Audit low-level container and process sandbox invocation scripts, specifically checking wrapper arguments for namespace isolation flags [[2]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap) [[4]](https://polarsparc.github.io/Linux/Bubblewrap.html). Verify that tools utilizing bubblewrap or similar isolation layers explicitly declare complete namespace separation where multi-tenant separation is required [[2]](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap) [[4]](https://polarsparc.github.io/Linux/Bubblewrap.html). Run inspections on active process namespaces using standard diagnostic utilities to confirm proper boundary enforcement.

### [Verified] Cross-Domain Transfer
This class of isolation failure manifests across multiple security boundaries, including container runtimes where Docker API defaults alter IPC shareability [[5]](https://bugs.launchpad.net/zun/+bug/2167446), and host-level desktop sandboxes sharing IPC channels with display servers [[1]](https://sqlite.org/forum/forumpost/1ff1afdef3cbe892?raw=). Similar boundary risks appear in AI agent execution environments that fail to fully restrict underlying host namespaces [[3]](https://palaimon.io/blog/coding-agents-bubblewrap-deep-dive).

### [Verified] Limits & Counter-Evidence
Certain sandbox architectures, such as gVisor, implement custom kernel subsystems that make native host namespace flags redundant or no-ops since isolation is enforced by design within the Sentry layer [[7]](https://gvisor.dev/docs/user_guide/personalities/bwrap). Furthermore, applying aggressive isolation flags like `--unshare-ipc` can occasionally break legacy GUI integrations reliant on shared memory mechanisms like MIT-SHM [[1]](https://sqlite.org/forum/forumpost/1ff1afdef3cbe892?raw=).

### Dossier Sources
- [1] [SQLite User Forum: SQLite database corruption with concurrent access...](https://sqlite.org/forum/forumpost/1ff1afdef3cbe892?raw=) (prior_art)
- [2] [Bubblewrap – Linux](https://webiano.digital/knowledge-base/linux/linux-security/bubblewrap) (prior_art)
- [3] [Palaimon GmbH](https://palaimon.io/blog/coding-agents-bubblewrap-deep-dive) (discovery_method)
- [4] [Bubblewrap - Pop Goes the Privilege!](https://polarsparc.github.io/Linux/Bubblewrap.html) (discovery_method)
- [5] [Bug #2167446 “Capsule creation fails with “non-shareable IPC” af...”...](https://bugs.launchpad.net/zun/+bug/2167446) (cross_domain)
- [6] [Container Vulnerabilities - Breakouts via Privileged Capabilities,...](https://mhdomer.github.io/posts/Container-Vulnerabilities) (cross_domain)
- [7] [Bubblewrap (bwrap) Personality - gVisor](https://gvisor.dev/docs/user_guide/personalities/bwrap) (counter_evidence)
- [8] [bwrap(1) · DOKK](https://dokk.org/manpages/debian/12/bubblewrap/bwrap.1.en) (counter_evidence)
