> **Automated Critic Score:** `10/10` (Python-Gated Single-Source)

# Teardown: Heartbreaker 💔

* **Primary Source Anchor:** Heartbreaker 💔 — Patrick Wardle (October 18, 2026) — [Primary Report](https://objective-see.org/blog/blog_0x8A.html)
* **Zero-Assumptions Context:** Under standard macOS operation, users execute compiled Mach-O binaries that perform user-space file read/write operations without modifying their own source code on disk or dynamically reinvoking local compiler toolchains.
* **Reusable Mental Model:** If an adversarial binary embeds its own build recipe and source code to recompile itself post-execution, static binary signatures become obsolete while runtime behavioral impact remains immutable.
* **Foundational Glossary (Strictly From This Article):**
  - **Endpoint Security framework:** Apple's native security framework enabling authorized endpoint clients to monitor and control system-level events such as file creation, modification, and process execution.
  - **Mach-O:** The standard file format for executables, object code, and shared libraries on macOS and iOS operating systems.
  - **Metamorphism:** A technique where malware automatically rewrites its own source or machine code across generations to alter static signatures while preserving core functional behavior.
  - **LaunchAgent:** A user-session-scoped configuration plist processed by `launchd` to manage persistent background daemons and applications on macOS.

---

## 1. How the Researcher Found It (The Messy Middle)
* **Seed clue:** Megan Carney discovered an ad hoc-signed ARM64 Mach-O binary named `heartbreaker` uploaded to VirusTotal in May 2025 that remained completely undetected by all antivirus engines.
* **Dead ends & gotchas:** Relying solely on static AV signatures failed because the binary was metamorphic and utilized embedded Rust dependencies (`mimicore`) to rebuild itself, shifting its cryptographic hashes between generations.
* **Breakthrough pivot:** Performing strings extraction on the binary revealed unmistakable Rust dependencies (`aes-gcm`, `mimicore`), metamorphic markers (`METAMORPHIC_MARKER_START`), and a hard-coded AES-256-GCM encryption key, guiding subsequent behavioral analysis inside an isolated virtual machine using `FileMonitor`.

---

## 2. Line-by-Line Wire-Level Dissection (Strictly From This Report)
**Attack Chain Flow:** `Mach-O Execution → LaunchAgent Persistence → AES-GCM File Overwrite (`.heartbreaker`) → Source Extraction & Metamorphic Recompilation (`cargo build`) → Binary Self-Replacement`

### Background
* **Under the hood:** The researcher presented a maths-driven, signature-free approach to generic ransomware detection using Apple's Endpoint Security framework and entropy-based file analysis, building upon the foundational concepts of *RansomWhere?*.
* **Trust boundary broken:** The assumption that ransomware detection requires brittle static file hashes or known sample signatures rather than observable behavioral impact.

### Analyzing Heartbreaker
* **Under the hood:** Initial static triage via `file` and `codesign` identified an ARM64 thin Mach-O binary with ad-hoc signing (`Identifier=heartbreaker-e2c97a640967e3f6`). Strings analysis surfaced the hard-coded AES key string `"g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub"`, Rust crate dependencies, and metamorphic markers. Runtime observation via `FileMonitor` (`ES_EVENT_TYPE_NOTIFY_OPEN`, `ES_EVENT_TYPE_NOTIFY_WRITE`, `ES_EVENT_TYPE_NOTIFY_RENAME`) showed recursive processing of the `~/Downloads` directory, truncating files, writing 12-byte nonces plus ciphertexts, appending `.heartbreaker` extensions, and dropping a `README.txt` ransom note.
```
% file heartbreaker
heartbreaker: Mach-O 64-bit executable arm64

% codesign -dvv heartbreaker
Identifier=heartbreaker-e2c97a640967e3f6
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=58520 flags=0x20002(adhoc,linker-signed) hashes=1825+0
Signature=adhoc
```
```
% strings heartbreaker

Encrypting file:
HEARTBREAKER WARNING!
Your system has been encrypted!
Please send 0.003 BTC ...

[dependencies]
aes-gcm = "0.10.3"
mimicore = { git = "https://github.com/saaaarwar/mimicore" }

Writing source to: modified_source.rs
Writing Cargo.toml to:
Writing build.rs to:
Running cargo build
Saving new executable

Transforming source code
METAMORPHIC_MARKER_START
METAMORPHIC_MARKER_END
```
```
"event" : "ES_EVENT_TYPE_NOTIFY_OPEN",
"file" : {
    "destination" : "/Users/user/Downloads/file.txt",
    ...

"event" : "ES_EVENT_TYPE_NOTIFY_WRITE",
"file" : {
    "destination" : "/Users/user/Downloads/file.txt",
    ...

"event" : "ES_EVENT_TYPE_NOTIFY_RENAME",
"file" : {
    "source" : "/Users/user/Downloads/file.txt",
    "destination" : "/Users/user/Downloads/file.txt.heartbreaker",
    ...
```
* **Trust boundary broken:** File system access controls permitting unauthorized user-space processes to recursively read, truncate, and overwrite user documents without restriction.

### Persistence
* **Under the hood:** Heartbreaker invokes `mimicore::add_to_startup()` at the start of execution, creating a persistent LaunchAgent plist at `~/Library/LaunchAgents/com.network.startup.plist` containing `RunAtLoad = true` pointing to the malware binary path.
```
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC
  "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">

<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.myapp.startup</string>

    <key>ProgramArguments</key>
    <array>
        <string>PATH_TO_HEARTBREAKER</string>
    </array>

    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
```
* **Trust boundary broken:** User session startup mechanisms (`launchd`) executing arbitrary binaries placed inside user-writable library directories upon login.

### Decrypting Heartbreaker
* **Under the hood:** Because Heartbreaker utilizes AES-256-GCM with a static, hard-coded 32-byte key (`g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub) and prepends an unencrypted 12-byte nonce to each ciphertext, encrypted files can be decrypted programmatically using symmetric primitives without paying the ransom.
```
SUFFIX = ".heartbreaker"
KEY = b"g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub"

def decrypt_one(source: Path, apply: bool, overwrite: bool) -> str:
    target = output_path(source)
    blob = source.read_bytes()

    nonce, ciphertext_and_tag = blob[:12], blob[12:]
    plaintext = AESGCM(KEY).decrypt(
        nonce,
        ciphertext_and_tag,
        None
    )
```
* **Trust boundary broken:** Embedding cryptographic key material inside untrusted client binaries, conflating obfuscation with true cryptographic security.

### Metamorphism?
* **Under the hood:** Heartbreaker embeds its own `main.rs` and `build.rs` source code at compile time via Rust's `include_str!` macro. Post-execution, it invokes the `mimicore` (or `metacore`) framework to strip previous junk functions, randomize variable identifiers (using prefixes like `r_`), generate random junk operations (`func_...`), shuffle function order, write a temporary Cargo project, and execute `cargo build --release` to compile a brand-new binary variant that replaces the original executable on disk.
```
fn rewrite() -> std::io::Result<()> {
    let source = include_str!("main.rs");
    let build_script = include_str!("../build.rs");

    mimicore::morph(
        &source,
        &cargo_toml,
        &build_script,
        15,
        exe_name,
    )?;

    Ok(())
}
```
* **Trust boundary broken:** Operating systems treating code recompilation and self-binary replacement within user-writable application directories as standard developer activity rather than malicious evasion.

### RansomWhere? vs. Heartbreaker
* **Under the hood:** RansomWhere? leverages Apple's Endpoint Security framework to monitor modified-file close events, detecting when an untrusted process rapidly generates high-entropy, encrypted files, and immediately suspending the offending process regardless of binary metamorphism or hash mutations.
* **Trust boundary broken:** Assuming binary mutation (metamorphism) is sufficient to bypass behavioral monitoring systems anchored on operational impact.

### Takeaways
* **Under the hood:** Summary of findings emphasizing that while Heartbreaker introduces novel source-level metamorphism on macOS, its fundamental operational requirements (accessing files, encrypting data, persisting, displaying ransom demands) remain visible to behavioral Endpoint Security mechanisms.
* **Trust boundary broken:** Over-reliance on static signatures and cryptographic hashes for malware classification in enterprise environments.

### 💕 Support
* **Under the hood:** Author acknowledgment pointing readers to Objective-See Foundation support channels, Patreon, and the annual *Objective by the Sea* (#OBTS) conference in Hawaii.
* **Trust boundary broken:** N/A (Community outreach and support section).

---

## 3. Primitive Transfer Bridge (Where This Pattern Lives Elsewhere)
* **macOS:** Self-modifying binaries and dynamic recompilation patterns mirror how malicious package installers dynamically invoke local interpreters (`swift`, `cargo`, `rustc`) to generate fresh execution payloads that evade static `EndpointSecurity` hash blocks.
* **AWS / IAM / Cloud:** Hard-coded static credentials embedded in client applications mirror hard-coded symmetric keys (`g_w`:...) where an attacker extracting binary artifacts recovers master decryption keys valid across all tenant instances.
* **SaaS / Enterprise Apps:** Polymorphic script generation mirrors attacks where malicious webhooks or template engines dynamically rewrite their execution tokens and payload structures to bypass Web Application Firewall (WAF) regex signatures while executing identical backend API queries.

---

## 4. Safe Personal-Mac Lab (5-10 Min)
* **Run locally:** Execute the following block in your terminal to simulate binary header parsing and metamorphic marker extraction using Python 3:
```cat << 'EOF' > /tmp/lab_demo.py
import os
import tempfile

def simulate_heartbreaker_parsing():
    mock_binary_content = b"METAMORPHIC_MARKER_START\nfn r_core_encryption() {}\nMETAMORPHIC_MARKER_END"
    
    with tempfile.NamedTemporaryFile(delete=False, suffix=".macho") as tmp:
        tmp.write(mock_binary_content)
        tmp_path = tmp.name

    print(f"[+] Created mock Mach-O artifact at: {tmp_path}")
    
    with open(tmp_path, "rb") as f:
        data = f.read()
    
    start_marker = b"METAMORPHIC_MARKER_START"
    end_marker = b"METAMORPHIC_MARKER_END"
    
    start_idx = data.find(start_marker)
    end_idx = data.find(end_marker)
    
    if start_idx != -1 and end_idx != -1:
        extracted_playground = data[start_idx + len(start_marker):end_idx]
        print(f"[+] Successfully isolated metamorphic playground zone:\n{extracted_playground.decode().strip()}")
    
    os.unlink(tmp_path)
    print(f"[+] Cleaned up temporary artifact: {tmp_path}")

if __name__ == "__main__":
    simulate_heartbreaker_parsing()
EOF
python3 /tmp/lab_demo.py
```
* **Verify:** Ensure the script successfully parses the metamorphic boundaries and cleans up its temporary file without raising exceptions.
* **What to look for:** Console output confirming extraction of the metamorphic playground block between `METAMORPHIC_MARKER_START` and `METAMORPHIC_MARKER_END`.
* **1-line cleanup:** `rm -f /tmp/lab_demo.py`

---

## 5. Blind Recall Check
* **60-Second Look Back:**
  * *Question 1:* Which CVE identifier was assigned to the authentication flaw in LiteLLM's MCP Gateway caused by improper OAuth2 header handling?
    <details><summary>Reveal Answer</summary>`CVE-2026-59822`</details>
  * *Question 2:* What specific directory and binary name did attackers use on the Langflow honeypot to camouflage their cryptominer inside standard AI developer tooling paths?
    <details><summary>Reveal Answer</summary>`/app/data/.claude/` with binary named `unicorn`</details>
* **Today's 2 Questions:**
  * *Question 1:* What specific Rust macro does Heartbreaker use at compile time to embed its own `main.rs` and `build.rs` source code directly into the compiled Mach-O binary?
    <details><summary>Reveal Answer</summary>`include_str!`</details>
  * *Question 2:* Which Apple framework does RansomWhere? leverage to monitor modified-file close events and detect rapid file encryption by untrusted processes?
    <details><summary>Reveal Answer</summary>Endpoint Security framework (`ES_EVENT_TYPE_NOTIFY_CLOSE` / modified-file close events)</details>
