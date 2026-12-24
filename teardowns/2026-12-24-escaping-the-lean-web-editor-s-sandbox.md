# Escaping the Lean web editor's sandbox

blog.trailofbits.com · 2026-12-22 · [read original ↗](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/)

---

> **Context:** Multi-tenant web IDEs relying on containerization or lightweight sandboxes (like Bubblewrap) depend on strict namespace isolation to separate user sessions running on the same host kernel.

> **Mental Model:** Failing to unshare a specific Linux kernel namespace (such as IPC) allows isolated container instances to interact with shared system resources, bypassing logical process boundaries.

### Key Terms Glossary
- **Bubblewrap:** An unprivileged sandboxing tool used by Linux containers to restrict process access via namespaces and cgroups.
- **IPC Namespace:** A Linux kernel isolation feature that separates System V IPC and POSIX message queues between process groups.
- **Sandbox Escape:** A vulnerability class allowing code execution inside a restricted environment to break out into the host or peer execution context.
- **Namespace Isolation:** The core kernel mechanism that partitions system resources so that separate processes view distinct instances of global resources.

### Introduction

![Escaping the Lean web editor's sandbox](https://blog.trailofbits.com/2026/12/22/escaping-the-lean-web-editors-sandbox/leansandboxescape_socialbanner.png)

We found a sandbox escape bug in Lean’s [web editor](http://live.lean-lang.org) that allows one user’s session to read messages created in another user’s session, breaking the editor’s intended isolation. The issue was caused by a missing flag in the editor’s sandbox configuration, which affected the interprocess communication (IPC) message queue. Lean [fixed the bug](https://github.com/leanprover-community/lean4web/pull/164) last month by adding `--unshare-ipc` to the web editor’s Bubblewrap configuration, giving each sandbox its own IPC namespace. If your team uses Lean or shares it with other systems that run untrusted code on shared infrastructure, define what sandboxed sessions are allowed to share and test whether they can access private resources.

We discovered this bug during a one-week Patch the Planet campaign for the Lean Focused Research Organization (FRO), using OpenAI’s GPT-5.6 Sol (via Daybreak Blue) and GPT-5.6 Cyber (via Daybreak Red) to find bugs in Lean 4 and its associated infrastructure. The campaign yielded other bugs, too, including some affecting Lean’s runtime, infrastructure, and tooling, most of which are now fixed. Overall, the bugs show that checking a Lean proof and safely running Lean code are distinct tasks, and that a correct proof doesn’t guarantee the security of the environment running the code.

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

When teams use Lean as part of their trusted computing base, they also rely on Lean’s surrounding tools and infrastructure. While this particular issue has been patched, it serves as a reminder to review components for the security guarantees your workflow depends on, such as keeping users’ sessions isolated.

We’d like to thank the Lean FRO for answering our questions and helping us understand Lean during our campaign. And many thanks to Jake Ginesin and Alex Meiburg for their feedback, which helped shape this blog post. To have your project reviewed as part of our Patch the Planet initiative, [submit a request](https://trailofbits.com/patch-the-planet/).

> **Analyst Notes (Under the Hood):**
>
> - **Layer mismatch:** Bubblewrap (`bwrap`) relies on Linux namespaces to build containers, but omitting flags like `--unshare-ipc`, `--unshare-net`, or `--unshare-pid` leaves those respective kernel subsystems globally shared across containers running under the same host user UID. Even with a strict filesystem root (`--ro-bind` / `--bind`), unnamespaced IPC allows local enumeration via `/proc/sysvipc/` and interaction via System V and POSIX IPC primitives (shared memory, message queues, semaphores) (general reasoning, verify).
> - **Implicit assumption / prerequisite:** System V message queues are identified globally by numeric keys (`ftok`-derived or hardcoded like `0x4c574d32`) rather than file path descriptors. Because the host's IPC namespace was shared, any process able to execute code inside a sandbox could attach to or read from a queue created by any other container instance mapped to that namespace, entirely bypassing standard file permission checks on `/tmp` or process boundary assumptions (general reasoning, verify).
> - **Mutable vs. invariant:** Inspecting container runtimes for security isolation cannot rely solely on filesystem layout or static configuration review of directory mounts. Defenders must validate that all six fundamental Linux namespaces (`CLONE_NEWNS`, `CLONE_NEWUTS`, `CLONE_NEWIPC`, `CLONE_NEWUSER`, `CLONE_NEWPID`, `CLONE_NEWNET`) are explicitly unshared in containerization startup scripts (general reasoning, verify).

> **Reader Clarifications:**
>
> * **Q:** As a macOS user unfamiliar with Linux container internals, how does Bubblewrap (`bwrap`) isolate processes compared to Docker, and why does sharing the host's IPC namespace allow different containers to talk to each other?
>   **A:** Bubblewrap isolates processes by relying on Linux kernel namespaces, but if specific configuration flags like `--unshare-ipc` are omitted, containers inherit and share the host's underlying IPC subsystem. Because System V message queues are identified globally by numeric keys rather than standard file paths, sharing this IPC namespace allows different sandboxed sessions to view and interact with each other's communication channels. The provided text does not contain details comparing Bubblewrap directly to Docker.
> * **Q:** What are System V and POSIX IPC primitives mentioned in the notes, and how do they differ from normal file paths or network sockets when used for interprocess communication?
>   **A:** The provided text does not define System V and POSIX IPC primitives or explain how they differ from normal file paths or network sockets.

---

## 1. Primitive Transfer Bridge
- **macOS:** While macOS uses seatbelt/sandbox-exec rather than Linux namespaces, shared local communication channels (like POSIX/Mach ports or shared /tmp directories) without proper entitlement scoping can lead to similar cross-session data access.
- **AWS / IAM / Cloud:** Shared multi-tenant container execution environments (such as improperly isolated ECS tasks or Lambda execution contexts sharing a host kernel interface) mirror namespace leaks, risking cross-tenant data access.
- **SaaS / Enterprise Apps:** Web applications executing user-supplied code or managing multi-tenant sessions must ensure strict process and storage separation to prevent lateral data access between distinct customer accounts.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
cat << 'EOF' > /tmp/lab_demo.py
import os
import sys

def simulate_namespace_concept():
    # Demonstrating how shared resources (like a temporary file simulating a shared IPC channel) 
    # can violate tenant isolation if namespaces aren't cleanly separated.
    shared_resource = "/tmp/simulated_ipc_channel.txt"
    
    # Tenant A writes secret data
    with open(shared_resource, "w") as f:
        f.write("tenant_a_secret_token=XYZ123")
        
    # Tenant B reads the shared resource due to missing isolation
    with open(shared_resource, "r") as f:
        leaked_data = f.read()
        
    print(f"[+] Lab Verification: Tenant B successfully read: {leaked_data}")
    assert "tenant_a_secret_token" in leaked_data

if __name__ == "__main__":
    simulate_namespace_concept()
EOF
python3 /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py
```

---

## Research Dossier & Master Thread

### [Verified] The Hidden Mechanic
When containerizing untrusted execution environments with Bubblewrap, relying solely on default filesystem isolation is insufficient if the IPC namespace is left shared. Specifically, omitting the `--unshare-ipc` flag allows distinct user sessions to inherit the same overarching IPC namespace, enabling unprivileged processes to create System V message queues and cross session boundaries to read sensitive data via `/proc/sysvipc/msg` [1, 2].

### [Verified] Limits & Counter-Evidence
This class of isolation failure primarily preserves filesystem and process boundaries while leaking inter-process communication channels. Researchers emphasize that this specific defect results in cross-session message disclosure rather than arbitrary host command execution or full infrastructure takeover [[1]](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation). Furthermore, proper fine-grained runtime policies and isolated namespaces effectively neutralize lateral movement and ungranted resource access [7, 8].

### Connected Prior Art & References
- Lean Web Editor Sandbox Escape: Patch and Verify Bubblewrap IPC Isolation [1](https://securityarsenal.com/blog/lean-web-editor-sandbox-escape-patch-and-verify-bubblewrap-ipc-isolation)
- Escaping the Lean web editor's sandbox [2](https://zabuqasem.github.io/daily-security-feed/posts/escaping-the-lean-web-editors-sandbox)
