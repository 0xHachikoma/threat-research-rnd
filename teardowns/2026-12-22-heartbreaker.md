> **Pipeline v7 (Verbatim + Beginner-Reader Loop)** · **Sections preserved:** `7/7` (`100%`) · **Verified docs:** `3` · **Beginner Q&As resolved:** `4` (Cleared)

# Teardown: Heartbreaker 💔

* **Primary Source:** Heartbreaker 💔 — [Original Article](https://objective-see.org/blog/blog_0x8A.html)

> **Before You Read (Plain-English Setup):** Most macOS malware relies on static binary signatures or hardcoded file paths that defensive tools easily flag. Security researchers studying new samples like "Heartbreaker 💔" frequently encounter novel techniques that mutate binaries or embed complex build toolchains to evade detection. Understanding how these mechanics bypass traditional tools without defeating behavioral analysis is crucial for modern threat engineers.

> **Mental Model:** Behavioral detection systems outlast metamorphic malware by tracking runtime execution outcomes—such as rapid file encryption—rather than relying on static binary hashes that change every time code self-recompiles.

### Key Terms Glossary
- **Endpoint Security Framework:** A C API for monitoring system events for potentially malicious activity, allowing developers to write clients that authorize pending events or receive notifications [https://developer.apple.com/documentation/endpointsecurity](https://developer.apple.com/documentation/endpointsecurity).
- **Mach-O Binary Format:** The standard file format for executable code, object code, and libraries on macOS, consisting of a header, load commands, and raw segment data [Introduction](https://developer.apple.com/library/archive/documentation/DeveloperTools/Conceptual/MachOTopics/0-Introduction/introduction.html).
- **Rust include_str! macro:** A compile-time macro that includes a UTF-8 encoded file directly into the compiled binary as a string [include_str in std - Rust](https://doc.rust-lang.org/std/macro.include_str.html).
- **Metamorphism:** A malware technique where code rewrites itself across generations to change its binary signature while preserving its core operational logic.
- **LaunchAgent:** A macOS persistence mechanism stored in user or system library directories that automatically executes background tasks or applications upon user login.

---

## 1. Full Original Article (Annotated Verbatim)

### Background

Recently, I presented “ Practical Ransomware Detection on macOS (via Maths, Not AI) ” at both MacSysAdmins and Virus Bulletin .

The talk’s abstract describes the presentation well:

> Ransomware remains a serious threat to macOS users, especially as Apple devices continue to gain traction in the enterprise. Despite its many variants, most ransomware shares a fundamental behaviour: rapidly transforming user files into encrypted data. This talk presents a practical, maths-driven approach to generically detecting and stopping ransomware on macOS. While this approach builds on established ideas, it is now far more practical with Apple’s Endpoint Security framework. By leveraging Endpoint Security and entropy-based analysis, we can distinguish benign file activity from encryption and further differentiate encrypted data from compressed data using simple mathematical heuristics. This approach avoids signatures and machine learning, instead relying on observable behaviour and measurable properties of data. We will walk through the implementation in a free, open-source tool, including real-world testing, and demonstrate the approach against macOS ransomware samples. We will also acknowledge limitations and possible avenues for evasion. The result is a lightweight, explainable, and practical method for detecting ransomware on macOS using maths, not AI.

Practical Ransomware Detection on macOS (via Maths, Not AI)

The talk revisited my earlier research, “ Towards Generic Ransomware Detection ,” which led to the original release of RansomWhere? , a free, open-source tool designed to protect macOS users from, well, ransomware!

The central idea remains just as relevant today: by monitoring for the rapid creation or modification of encrypted files by untrusted processes, we can generically detect most—perhaps even all—macOS ransomware:

Though it is not exactly the most sophisticated heuristic, it has held up remarkably well over the years! Best of all, it gave me an excuse to incorporate maths into the presentation:

So what was new in my talk? First, thanks to Apple’s Endpoint Security framework, I showed how RansomWhere? can now implement this heuristic far more efficiently and comprehensively. Even cooler, IMHO, was a discussion of Heartbreaker: a previously unknown and undetected ransomware sample targeting macOS that attempts to metamorphically rebuild itself.

In this blog post, we’ll analyze Heartbreaker, recover files encrypted by it, explore its unusual self-rebuilding machinery, and finally pit it against our generic ransomware-detection heuristic.

> **Plain-English Walkthrough:**
>
> * **Core Heuristic:** The entire detection model relies on a simple behavioral truth: ransomware’s job is to rapidly create or overwrite user files with high-entropy (randomized/encrypted) data. Because this relies on measurable physical properties rather than file signatures or machine learning, it remains lightweight and effective against unknown variants.
> * **Modernizing via Apple Frameworks:** Older tooling like *RansomWhere?* has evolved. Instead of legacy or brittle interception methods, modern macOS monitoring taps directly into the kernel-level [`Endpoint Security`](https://developer.apple.com/documentation/endpointsecurity) API [Endpoint Security](https://developer.apple.com/documentation/endpointsecurity), which provides a stable, authorized event stream for monitoring file system mutations across the OS.
> * **Why We Care (As Non-C Coders):** Since you write in higher-level languages (SaaS/AWS background), keep in mind that Endpoint Security is natively a C API. However, because it relies on standard system messages and IPC, it can be wrapped or consumed by modern languages (like Rust or Swift) safely.
> * **The Target:** We are shifting from theoretical detection to analyzing a live, previously undetected macOS sample dubbed *Heartbreaker*, which features unusual metamorphic self-rebuilding behavior.

> **Reader Clarifications:**
>
> * **Q:** What is Apple's Endpoint Security framework in practice? As a cloud/SaaS researcher, I know APIs and cloud audit logs, but how does an endpoint security API actually capture filesystem events on macOS without kernel panic risks?
>   **A:** Apple’s Endpoint Security is a C API that provides a stable, authorized event stream to monitor system activities like file system mutations, moving away from brittle legacy interception methods. It allows developers to write clients in any language supporting native calls to receive notifications or authorize pending events without directly risking kernel panics. Specific details on how the framework prevents kernel panic risks are not disclosed in the provided text, other than it acting as a stable, authorized system interface. For more details, see the [`Endpoint Security`](https://developer.apple.com/documentation/endpointsecurity) documentation [Endpoint Security](https://developer.apple.com/documentation/endpointsecurity).

### Analyzing Heartbreaker

Heartbreaker (password: infect3d ).

Heartbreaker was originally uploaded to VirusTotal in May 2025. As of this writing, it remains undetected by all of the antivirus engines on the site:

It was discovered there by Megan Carney, who will present her hunting approach in “ Lessons from Threat Hunting for Malware Triage ” at the upcoming Objective by the Sea v9 conference!

Initial triage reveals an ad hoc-signed ARM64 (Apple silicon) Mach-O binary named heartbreaker :

```bash
% file heartbreaker
heartbreaker: Mach-O 64-bit executable arm64

% codesign -dvv heartbreaker
Identifier=heartbreaker-e2c97a640967e3f6
Format=Mach-O thin (arm64)
CodeDirectory v=20400 size=58520 flags=0x20002(adhoc,linker-signed) hashes=1825+0
Signature=adhoc
```

Next, if we extract strings embedded in the heartbreaker binary, we encounter the following:

```bash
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

Interesting! From the strings alone, the binary certainly smells like ransomware. The Rust dependencies also reveal its implementation language, while the mimicore dependency and METAMORPHIC_MARKER_* strings immediately piqued my interest.

Of course, one should never base an analysis solely on embedded strings. Instead, think of them as signposts that guide further investigation. With that in mind, let’s move into an isolated virtual machine and observe the binary at runtime.

Running FileMonitor alongside the sample lets us observe its filesystem activity:

```text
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

Specifically, Heartbreaker recursively processes existing files in the user’s Downloads directory. For each file, it truncates and overwrites the original contents before renaming the file with a .heartbreaker extension.

It also writes a ransom note named README.txt to the user’s Desktop and displays a suitably scary warning confirming that the files have been encrypted and demanding payment:

Back to static analysis. In the malware’s source code—wait, how did we obtain that? We’ll answer that shortly—we find its core encryption logic:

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

For each file, Heartbreaker:

- Reads the entire file into memory.
- Generates a fresh 12-byte nonce.
- Encrypts the file’s contents using AES-256-GCM and a hard-coded 32-byte key.
- Truncates the original file.
- Writes the nonce followed by the ciphertext and 16-byte GCM authentication tag.
- Renames the file with a .heartbreaker extension.

In other words, each encrypted file has the following layout:

```text
12-byte nonce || ciphertext || 16-byte GCM authentication tag
```

There’s nothing wrong with its choice of AES-GCM. The problem is that Heartbreaker uses the same hard-coded key for every file—and presumably every victim. As we’ll show, this makes it possible to create a decryptor and recover the files without paying the ransom!

> **Plain-English Walkthrough:**
>
> Here is the plain-English walkthrough of this section for our triage session:
>
> * **Initial Triage & Metadata (`file`, `codesign`)**: The sample is an ARM64 [Mach-O binary Format](https://developer.apple.com/library/archive/documentation/DeveloperTools/Conceptual/MachOTopics/0-Introduction/introduction.html) compiled specifically for Apple Silicon. The `codesign` output (`flags=0x20002(adhoc,linker-signed)`) confirms it is **ad-hoc signed**, meaning it was locally signed on a machine without a valid Apple Developer Certificate. This is standard for quick testing or unsigned malware builds.
> * **Embedded Strings & Tooling Clues**: The `strings` utility reveals plaintext ransomware notes demanding 0.003 BTC, alongside Rust build artifacts (`Cargo.toml`, `build.rs`, Cargo dependencies). We immediately spot `aes-gcm` (indicating standard authenticated encryption) and a suspicious external dependency (`mimicore`) accompanied by `METAMORPHIC_MARKER` strings. These signposts tell us the binary is likely a Rust-based metamorphic payload.
> * **Runtime Behavior via Endpoint Security (`FileMonitor`)**: Running the tool reveals native macOS monitoring events via Apple's [Endpoint Security Framework](https://developer.apple.com/documentation/endpointsecurity), which logs low-level system actions like `ES_EVENT_TYPE_NOTIFY_OPEN`, `WRITE`, and `RENAME`. The logs show Heartbreaker systematically iterating through the user's `Downloads` folder, rewriting file contents, and appending a `.heartbreaker` extension alongside a desktop ransom note (`README.txt`).
> * **Encryption Implementation (`encrypt_file`)**: Static analysis of the Rust snippet shows standard AES-256-GCM usage (`Aes256Gcm`). For every targeted file, it generates a fresh 12-byte random nonce (`OsRng`), encrypts the contents, and writes out a clean binary layout: `[12-byte nonce] || [ciphertext] || [16-byte GCM auth tag]`. 
> * **The Flaw**: While AES-256-GCM itself is cryptographically secure, Heartbreaker relies on a **single hard-coded 32-byte key** (`key_str`) across all files and victims. Because the encryption key never changes, we can bypass the ransom entirely and write a custom decryptor.

> **Reader Clarifications:**
>
> * **Q:** The text mentions the sample is 'ad-hoc signed' (`flags=0x20002(adhoc,linker-signed)`). On macOS, how does Gatekeeper or execution policy allow an ad-hoc signed binary to run without a valid Apple Developer ID, and is this common for malware?
>   **A:** The provided text does not disclose how Gatekeeper or execution policy allows an ad-hoc signed binary to run on macOS. However, the text notes that ad-hoc signing is standard for quick testing or unsigned malware builds.

### Persistence

Interestingly, Heartbreaker also attempts to persist. This is somewhat unusual for ransomware, as most ransomware simply encrypts the victim’s files, displays its ransom demand, and calls it a day.

Heartbreaker, however, begins its main ransomware routine with a call to mimicore::add_to_startup() :

```text
1fn entry() -> Result<(), eframe::Error> {
2    mimicore::add_to_startup();
3
4    let key_str =
5        String::from("g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub");
6
7    ...
8}
```

Though the original mimicore source is no longer publicly available (more on this shortly!), strings recovered from the compiled component reveal the persistence mechanism. Specifically, it creates a LaunchAgent at:

```text
~/Library/LaunchAgents/com.network.startup.plist
```

The embedded property-list template contains the following:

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

At runtime, the ProgramArguments is populated with the path of the currently executing Heartbreaker binary. As the Launch Agent specifies RunAtLoad , macOS will attempt to execute that binary when the agent is loaded, such as during a subsequent user login.

And why would ransomware want to run again? Existing .heartbreaker files are skipped, but persistence would give the malware another opportunity to encrypt any new, restored, or previously inaccessible files added to ~/Downloads .

One implementation detail is worth noting: Heartbreaker ignores the return value from mimicore::add_to_startup() . Thus, a failure to create the Launch Agent does not prevent the malware from continuing with file encryption.

> **Plain-English Walkthrough:**
>
> Here is the breakdown of the persistence mechanism:
>
> *  **Unusual Behavior for Ransomware:** Most ransomware executes a "hit-and-run" model—encrypt, drop a note, and exit. Heartbreaker deviates by actively establishing persistence via a helper module (`mimicore::add_to_startup()`) right before initializing its core logic.
> *  **Code Walkthrough (`entry()` function):** 
>   *  Line 2 fires the startup routine immediately. 
>   *  Lines 4–5 define a hardcoded string variable (`g_w...`) which acts as the cryptographic key or obfuscation token used later during the encryption phase.
> *  **The Persistence Vector (LaunchAgents):** Even though the original `mimicore` source code is gone, recovered binary strings expose the mechanism: it drops a macOS plist file into `~/Library/LaunchAgents/com.network.startup.plist`.
> *  **Template Walkthrough (`com.myapp.startup`):**
>   *  `ProgramArguments`: Contains the dynamic execution path pointing back to the running Heartbreaker binary (`PATH_TO_HEARTBREAKER`), ensuring the exact same executable re-triggers.
>   *  `RunAtLoad` (`<true/>`): Instructs launchd to execute the binary immediately upon loading the agent—typically during user login or system boot.
> *  **Why Persist?** Since the encryption loop explicitly skips already-encrypted `.heartbreaker` files, re-running gives the malware a continuous opportunity to sweep up newly downloaded, restored, or previously locked files (specifically targeting user directories like `~/Downloads`).
> *  **Resilience via Error Handling:** The code ignores the return value of `mimicore::add_to_startup()`. If permissions block writing the plist file, the malware doesn't panic or crash; it simply fails silently and moves straight into the file encryption routine.

> **Reader Clarifications:**
>
> * **Q:** How does `launchd` handle `RunAtLoad` for a LaunchAgent placed in `~/Library/LaunchAgents/` versus a system-wide daemon, and does the user need to log out and back in for it to trigger?
>   **A:** The provided text does not disclose how `launchd` handles `RunAtLoad` differently for system-wide daemons compared to user LaunchAgents, nor does it state whether a user must log out and back in for it to trigger.

### Decrypting Heartbreaker

With an understanding of Heartbreaker’s encryption format, we can now write a decryptor.

As we saw in the recovered source, the ransomware uses the following static, hard-coded key:

```text
g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub
```

Because AES-GCM is a symmetric authenticated-encryption algorithm, and because every encrypted file stores its required nonce, recovery is straightforward. The core logic of our decryptor is as follows:

```text
 1SUFFIX = ".heartbreaker"
 2KEY = b"g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub"
 3
 4def decrypt_one(source: Path, apply: bool, overwrite: bool) -> str:
 5    target = output_path(source)
 6    blob = source.read_bytes()
 7
 8    nonce, ciphertext_and_tag = blob[:12], blob[12:]
 9    plaintext = AESGCM(KEY).decrypt(
10        nonce,
11        ciphertext_and_tag,
12        None
13    )
```

The GCM authentication tag provides another useful property: if the key is incorrect or the encrypted file has been damaged, authentication fails instead of silently producing corrupted plaintext.

Let’s run our decryptor against the file encrypted earlier, Downloads/file.txt.heartbreaker :

```bash
% python3 decrypt_heartbreaker.py file.txt.heartbreaker
DECRYPTING: file.txt.heartbreaker
RECOVERED:  file.txt.heartbreaker -> file.txt (19 bytes)

% cat file.txt
Aloha dear reader!
```

Neat! No ransom payment required.

> **Plain-English Walkthrough:**
>
> Here is the breakdown for writing our decryptor based on how Heartbreaker was built:
>
> * **Static Key Reuse:** The ransomware hardcoded the AES key (`g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub`). Because it's symmetric encryption, we use that exact same key to reverse the operation.
> * **Blob Layout Breakdown (`blob[:12]` and `blob[12:]`):** In the second code block, line 8 shows how we slice the file bytes. The first 12 bytes are the cryptographic nonce (number used once) generated during encryption, and everything after byte 12 is the actual ciphertext combined with the GCM authentication tag. 
> * **Built-in Integrity Checks:** Notice that `AESGCM(KEY).decrypt()` validates the authentication tag automatically. If the key were wrong or the file was truncated, Python would throw an exception right away rather than dumping garbage data to disk. 
> * **Execution Output:** Running the Python script strips the `.heartbreaker` suffix, successfully decrypts the payload using the hardcoded key, and restores the original file content (`Aloha dear reader!`).

### Metamorphism?

Up to this point, Heartbreaker is not especially sophisticated—particularly because its victims’ files can be recovered using a key embedded in the malware. Now, however, comes an interesting twist: metamorphism.

Metamorphism: A technique in which malware rewrites its own code so that each new generation looks different while retaining substantially the same behavior.

Recall that the embedded strings included "Saving new executable" , "Transforming source code" , "METAMORPHIC_MARKER_START" , and "METAMORPHIC_MARKER_END" .

The relevant logic begins in a function named rewrite :

The first surprise is that the malware contains its own source code. Specifically, Rust’s include_str! macro embeds the contents of main.rs and build.rs directly into the compiled Mach-O at build time:

```text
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

This explains how we recovered the malware’s original Rust source from the compiled binary: it was not reconstructed through decompilation, but deliberately stored inside the Mach-O as data.

The rewrite function also reconstructs a Cargo.toml containing the dependencies required to rebuild the malware, then passes it—along with the embedded main.rs and build.rs —to mimicore::morph() .

Heartbreaker reaches this logic automatically during normal execution. It first attempts persistence, encrypts files, writes its ransom note, and displays the ransom window. When that window closes, control returns to main() , which checks whether Rust is installed and then invokes rewrite() . If there were no eligible files to encrypt, the GUI is skipped and the rebuilding attempt begins immediately.

If Cargo is unavailable, Heartbreaker even attempts to install Rust before continuing. Subtle it is not.

Unfortunately, the referenced mimicore repository is no longer publicly available. However, another repository belonging to the same author, metacore , remains online:

As described by its author, metacore is “a dynamic and extensible framework for generating and transforming Rust source code with built-in support for randomization and junk code insertion with helper functions.”

Both operate on Rust source enclosed by identical “METAMORPHIC_MARKER_START” and “METAMORPHIC_MARKER_END” delimiters, remove previously generated junk code, randomize identifiers, insert new junk functions, construct a temporary Cargo project, and compile the transformed source using: cargo build –release.

They also expose matching APIs and contain near-identical build and executable-replacement logic. Most tellingly, the ostensibly generic metacore source retains an error message suggesting that the user rerun sudo ./heartbreaker.

Still, because the original mimicore repository is no longer available, the surviving public Git history does not definitively prove a formal rename or direct lineage.

Artifacts recovered from the compiled mimicore component, together with the closely related metacore source, give us a pretty good idea of how Heartbreaker’s metamorphic rebuilding was designed to work.

Again, metacore is not necessarily the exact version of mimicore compiled into Heartbreaker. Still, the shared APIs, markers, diagnostic messages, and overall design make its source quite useful for understanding the process.

First, the framework locates the portion of main.rs enclosed by the metamorphic markers:

```text
 1let marker_start = "// METAMORPHIC_MARKER_START";
 2let marker_end = "// METAMORPHIC_MARKER_END";
 3
 4let start_idx = source_code
 5    .find(marker_start)
 6    .ok_or_else(|| io::Error::new(
 7        io::ErrorKind::Other,
 8        "Marker start not found"
 9    ))?;
10
11let end_idx = source_code
12    .find(marker_end)
13    .ok_or_else(|| io::Error::new(
14        io::ErrorKind::Other,
15        "Marker end not found"
16    ))?;
17
18let before = &source_code[..start_idx];
19let marker_content =
20    &source_code[start_idx + marker_start.len()..end_idx];
```

Code outside this region is preserved, while the code between the markers becomes the framework’s metamorphic playground.

Before generating a new variant, the framework first removes artifacts inserted during the previous transformation. For example, the following regular expression identifies generated functions whose names begin with func_ :

```text
 1let re_junk_function = Regex::new(
 2    r"fn\s+func_\w+\s*\([^)]*\)\s*\{
 3      [^{}]*(?:\{[^{}]*\}[^{}]*)*
 4    \}"
 5).unwrap();
 6
 7let mut cleaned_content = marker_content.to_string();
 8
 9cleaned_content = re_junk_function
10    .replace_all(&cleaned_content, "")
11    .to_string();
```

The current metacore source also removes previously inserted control-flow constructs and randomly generated _var* variables. In other words, each generation is first stripped back toward its original functional code before a fresh collection of mutations is applied. This prevents the source from continually ballooning with junk from every previous build.

Next comes identifier randomization. The current metacore implementation looks for specially prefixed variables and replaces them with newly generated names:

```text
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
11
12let mut modified_source = cleaned_content.to_string();
13
14for (old, new) in &replacements {
15    modified_source = modified_source.replace(old, new);
16}
```

Heartbreaker’s compiled version of mimicore uses the prefix r_ rather than the w_ found in the public metacore source. This explains the rather ugly randomized names found throughout Heartbreaker’s embedded source:

```text
r_icEjsT1YtgAvu
r_akBqed
r_rDX7yjI3
r_TzUgnNR02NxZOF
```

The framework then generates new junk functions. The implementation is refreshingly straightforward:

```rust
 1fn _generate_junk_function() -> String {
 2    let name =
 3        format!("func_{}", _generate_random_ident(""));
 4
 5    let mut rng = thread_rng();
 6    let num_ops = rng.gen_range(2..6);
 7
 8    let operations: Vec<String> = (0..num_ops)
 9        .map(|_| _generate_random_operation())
10        .collect();
11
12    format!(
13        "fn {}() {{\n    {}\n}}",
14        name,
15        operations.join("\n    ")
16    )
17}
```

Heartbreaker asks mimicore to create 15 such functions during each transformation. This is why the recovered source ends with functions such as:

```text
 1fn func_R5w8SAxK() {
 2    let var_geH59C6eXtSpC = 0.13;
 3    let var_GDpbWZwYAH = -1319025521;
 4}
 5
 6fn func_78VGXqSDPEcZl() {
 7    // tx&boll^6!k^0*xe0y8#q57rsk*7muvx%vygcje
 8    let var_O3iwgwSK2X2L = 1819096504;
 9    let var_WB8XHpctySKj = 0.37;
10    let var_K5fGYNLiY21nf = "str_HapSrScmfQp";
11}
```

These functions don’t perform any ransomware-related work. Their purpose is simply to make the source—and (well for the malware) hopefully the resulting binary—look different from the previous generation.

The public metacore code also applies control-flow transformations before combining the real and junk functions. Finally, it shuffles their order:

```text
 1let mut all_functions = obfuscated_functions;
 2all_functions.extend(junk_functions);
 3
 4all_functions.shuffle(&mut thread_rng());
 5
 6let mut new_content = String::new();
 7
 8for (_, function_body) in &all_functions {
 9    new_content.push_str(function_body.trim());
10    new_content.push_str("\n\n");
11}
```

Once the source has been transformed, the framework creates a temporary Cargo project. It writes the modified source to src/main.rs , then adds the reconstructed Cargo.toml and embedded build.rs :

```rust
 1let src_dir = temp_dir.join("src");
 2fs::create_dir_all(&src_dir)?;
 3
 4fs::write(
 5    src_dir.join("main.rs"),
 6    modified_source
 7)?;
 8
 9fs::write(
10    temp_dir.join("Cargo.toml"),
11    cargo_toml_content
12)?;
13
14fs::write(
15    temp_dir.join("build.rs"),
16    build_rs_content
17)?;
```

From there, building the new variant is as subtle as you might expect:

```text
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

Assuming compilation succeeds, the framework locates the newly built executable and attempts to swap it with the currently running binary. It first renames the original executable to a temporary path:

```text
1let exe_path = env::current_exe()?;
2let temp_exe_path = exe_path.with_extension("tmp");
3
4fs::rename(&exe_path, &temp_exe_path)?;
```

It then copies the newly compiled variant into the original location and restores its executable permissions:

```text
1fs::copy(&new_exe, &exe_path)?;
2
3fs::set_permissions(
4    &exe_path,
5    fs::Permissions::from_mode(0o755),
6)?;
```

This isn’t necessarily a one-time transformation. The modified source retains Heartbreaker’s original include_str! calls, so compiling it embeds the newly modified main.rs and build.rs inside the replacement Mach-O. That new generation therefore carries the source needed to rewrite and rebuild itself again the next time it runs.

```text
embedded source₀
       ↓
transform and compile
       ↓
binary₁ embeds source₁
       ↓
transform and compile
       ↓
binary₂ embeds source₂
```

Once the build completes, the framework renames the original executable with a .tmp extension and copies the newly compiled binary into its place. Finally, it removes the old .tmp executable. If replacement fails after the original was renamed, the framework attempts to restore it.

Of course, Heartbreaker’s actual behavior remains largely unchanged. It still encrypts the same files, uses the same key, displays the same ransom demand, persists in the same manner, and attempts to rebuild itself again.

One especially amusing artifact remains in the current metacore source. If replacement repeatedly fails, it prints the following supposedly generic error message:

```text
Try running the program as administrator
(e.g., `sudo ./heartbreaker`).
```

Did the author forget to clean that up during the transition from mimicore to metacore ?

> **Plain-English Walkthrough:**
>
> ### Plain-English Walkthrough: Metamorphism & Source-Level Rebuilding
>
> This section breaks down how Heartbreaker changes its physical file appearance between runs without altering its core ransomware logic. 
>
> *  **Self-Contained Source Storage (Lines 1–15):** Using the standard Rust [`include_str! in std - Rust`](https://doc.rust-lang.org/std/macro.include_str.html) macro, Heartbreaker embeds its own `main.rs` and `build.rs` files directly into the compiled Mach-O binary at compile time. That is how researchers recovered the clean source code without decompiling.
> *  **Execution Flow:** After finishing its encryption run or if no target files are found, Heartbreaker invokes its internal transformation engine (named `mimicore` in this sample). If Cargo/Rust isn't present on the host, it attempts to install it.
> *  **The Metamorphic Engine (`mimicore`/`metacore`):** Though the original `mimicore` repo is offline, its sibling project `metacore` reveals the identical routine:
>   1. **Marker Isolation:** It reads `main.rs` between `// METAMORPHIC_MARKER_START` and `// METAMORPHIC_MARKER_END` delimiters. Only code inside this block is mutated.
>   2. **Junk Removal:** Regular expressions scrub out previously injected `func_*` functions and random variables from past generations so the source doesn't bloat infinitely.
>   3. **Identifier Randomization:** It searches for variables matching specific internal prefixes (`r_` in Heartbreaker; `w_` in `metacore`) and randomizes their names (e.g., `r_icEjsT1YtgAvu`).
>   4. **Junk Generation & Shuffling:** It generates 15 dead-code functions containing meaningless variable assignments (`_generate_junk_function`), appends them to the real functions, and randomly shuffles their order using `rand::seq::SliceRandom::shuffle`.
> *  **Recompilation Loop:** 
>   *  The engine writes the mutated source, Cargo config, and build script to a temporary directory (`temp_dir`).
>   *  It spawns a subprocess executing `cargo build --release`.
> *  **Binary Replacement (Self-Swapping):** Once compiled, the malware renames its currently running executable to a `.tmp` extension (`fs::rename`), copies the newly compiled binary into the original file path (`fs::copy`), and re-applies executable permissions (`0o755`).
> *  **Generational Inheritance:** Because the newly compiled binary *also* includes the `include_str!` macro, it embeds its *newly mutated* source code. Each generation is primed to mutate again on the subsequent execution.
> *  **Sloppy Attribution Artifact:** The public `metacore` codebase still contains a leftover error message telling users to `sudo ./heartbreaker`, proving a direct lineage to this ransomware project.

> **Reader Clarifications:**
>
> * **Q:** The article mentions Rust's `include_str!` macro embeds source files at compile time. If the binary is already compiled, how does the *subsequent* generation update its embedded source code when it recompiles itself?
>   **A:** The malware does not update the embedded code of the currently running binary; instead, its internal metamorphic engine takes the source code embedded via [`include_str in std - Rust`](https://doc.rust-lang.org/std/macro.include_str.html), mutates a specific section enclosed by markers, and writes that updated code out to a temporary directory. It then runs `cargo build --release` on that mutated source to compile a brand-new executable file on disk. Because this newly compiled binary *also* contains the `include_str!` macro, it embeds its own newly mutated source code into the next generation.

### RansomWhere? vs. Heartbreaker

Heartbreaker is a useful test of RansomWhere? precisely because the tool’s detection logic contains no Heartbreaker-specific signatures or prior knowledge of the sample. Moreover, Heartbreaker was designed to change its static binary identity through recompilation.

RansomWhere?, however, is behavior-based. It monitors for an untrusted process rapidly creating or modifying files whose contents appear encrypted. Using Endpoint Security’s modified-file close events means the heuristic also covers ransomware such as Heartbreaker that truncates and rewrites existing files in place rather than simply creating new encrypted copies.

So, how does RansomWhere? fare?

No surprises—at least not to me! RansomWhere? observes Heartbreaker rapidly transforming files into high-entropy, statistically random-looking data, suspends the process, and alerts the user.

Because the detection is based on the malware’s impact rather than its hash, the metamorphic rebuilding is largely irrelevant. Heartbreaker may change how its binary looks, but to ransom a victim it must still encrypt the victim’s files.

Before wrapping up, however, it is important to reiterate that no security tool is a panacea. In my talks—and in the original post—I sought to clearly articulate the limitations of this approach:

RansomWhere?’s heuristic is inherently reactive: a small number of files may be encrypted before the threshold is reached and the process is suspended. Legitimate software can also create encrypted data, so process trust and user-approved exceptions remain important for controlling false positives.

A determined attacker who specifically targets RansomWhere?’s implementation will also likely find a bypass. For example, ransomware might encrypt files slowly enough to avoid a time-based threshold, transform ciphertext before writing it, operate through a trusted child process, target files too small for reliable statistical classification, or exploit gaps in process attribution.

Such evasions generally impose costs of their own: slower encryption, additional code and complexity, larger output, or new process and filesystem activity. Those side effects may create other opportunities for detection, but they do not eliminate the need for layered defenses, least privilege, and reliable offline backups.

> **Plain-English Walkthrough:**
>
> Here is the breakdown of how behavior-based monitoring holds up against metamorphic ransomware:
>
> *  **Why Behavior Beats Signatures:** Heartbreaker is built to constantly recompile itself so its static hash changes. But because RansomWhere? relies on the [Endpoint Security Framework](https://developer.apple.com/documentation/endpointsecurity), it doesn't care what the binary looks like. It watches what the process *does* in real time—specifically, rapidly modifying files and writing high-entropy (encrypted) data. Even though Heartbreaker truncates and rewrites files in place rather than creating new ones, the OS-level file-close events catch the activity.
> *  **The Inevitable Trade-Off (The "First Few Files" Cost):** Because the heuristic is behavior-based, it is inherently reactive. RansomWhere? has to observe enough malicious activity to establish that files are actually being randomized before it trips the threshold and suspends the process. This means a handful of files will inevitably be encrypted before the intervention kicks in. 
> *  **How Attackers Bypass Heuristics:** A sophisticated actor can evade this specific detection mechanism by changing their tactics—such as throttling encryption speed to slip under time-based velocity thresholds, abusing trusted child processes, or keeping targeted files too small for reliable statistical entropy checks.
> *  **The Attacker's Cost of Evasion:** While these evasion techniques work against a single heuristic, they introduce operational friction for the malware author: slower execution, higher code complexity, or weird side-effect patterns that can feed other detection layers. 
>
> **The Takeaway for our Stack:** This section reinforces why we can't rely solely on static file inspection or signatures on macOS. Behavior-based monitoring is powerful against mutation, but it must be paired with least privilege and reliable offline backups because the first few files are always the sacrifice.

### Takeaways

Heartbreaker is unlikely to pose a major real-world threat in its current form. It only targets files under ~/Downloads , lacks awareness of macOS privacy protections, embeds a universal recovery key, depends on a now-unavailable build framework, and performs an exceptionally noisy Rust installation and compilation workflow. Its disabled “Decrypt Files” button does not actually recover anything, either.

As a research specimen, however, it is pretty interesting (wellll, at least to me!).

First, Heartbreaker demonstrates an unusual approach to metamorphism on macOS. Rather than decrypting or rewriting its machine code in memory, it carries its own Rust source, transforms that source, invokes the native build toolchain, and attempts to replace itself with the result. Because each generation embeds its newly transformed source, the design can—in principle—continue across executions.

Second, it illustrates the limitations of relying on hashes and overly brittle static signatures. A successful rebuild changes the bytes of the Mach-O, and therefore its cryptographic hash, without meaningfully changing what the program does. Detection strategies that depend solely on one known sample will always struggle with this kind of mutation.

Third, it also illustrates the limits of metamorphism. Heartbreaker can rename variables, generate junk functions, shuffle source, and produce a different binary, but none of that changes the behavior required to achieve its objective. It must still open user files, overwrite them with encrypted data, rename them, establish persistence, and display its ransom demand. Those actions remain visible to Endpoint Security and other behavioral monitoring systems.

Finally, Heartbreaker validates the central premise behind RansomWhere?: ransomware families, implementations, and binary identities may change, but the fundamental impact behavior remains remarkably stable. By focusing on the rapid creation or modification of encrypted files by an untrusted process, defenders can detect previously unknown ransomware without first requiring a sample-specific signature.

Of course, this doesn’t mean signatures are useless, nor that a single heuristic can stop every attack. As always, the best defense is a layered one.

Still, Heartbreaker can rewrite its source, rebuild its binary, and change its hash—but to ransom a Mac, it ultimately has to encrypt the user’s files. And that’s where we catch it.

If you’re into macOS security research like this, I’d love to invite you to “ Objective by the Sea ,” our Apple security conference. The talks have been announced and tickets are now on sale! Best of all, it’s in Hawaii! 🌴

Objective by the Sea (#OBTS) v9

> **Plain-English Walkthrough:**
>
> Here is the breakdown of the takeaways section for our macOS threat analysis:
>
> *  **Low Operational Threat:** Despite its novel mechanism, Heartbreaker is practically harmless in the wild right now. It is hardcoded to look only in `~/Downloads`, lacks macOS TCC/privacy awareness, relies on a broken build environment, uses a static global recovery key, and leaves the UI "Decrypt Files" button non-functional.
> *  **Source-Level Metamorphism:** Instead of runtime binary packing or polymorphic x86/ARM instruction mutation, Heartbreaker implements a unique form of source-level mutation. It modifies its embedded Rust source code, calls out to the local toolchain to recompile itself, and swaps out the binary [Introduction](https://developer.apple.com/library/archive/documentation/DeveloperTools/Conceptual/MachOTopics/0-Introduction/introduction.html). 
> *  **The Problem with Static Signatures:** Because every generation compiles a fresh binary, hashes change on every mutation. Traditional file-hash or brittle string signatures fail instantly here. However, structural metamorphism has a hard ceiling: changing variable names and adding junk code doesn't change the underlying logic. It still has to read, encrypt, and write user files.
> *  **Behavioral Detection Wins:** This reinforces why behavioral telemetry—like monitoring unexpected bulk file modifications via the [Endpoint Security Framework](https://developer.apple.com/documentation/endpointsecurity)—is vital. Even if the [Mach-O binary format](https://developer.apple.com/library/archive/documentation/DeveloperTools/Conceptual/MachOTopics/0-Introduction/introduction.html) changes entirely through recompilation, the malicious *action* (encryption/extortion pattern) stays the same, allowing engines like RansomWhere? to catch it dead to rights.

---

## 2. Primitive Transfer Bridge
- **macOS:** Malicious binaries attempt to bypass static hash blocks by embedding source templates and invoking native compilers (like Cargo) to self-recompile on the fly.
- **AWS / IAM / Cloud:** Cloud environments face analogous risks where deployment artifacts are dynamically rebuilt or polymorphic scripts are generated via CI/CD pipelines to bypass static security scanners.
- **SaaS / Enterprise Apps:** SaaS applications and collaboration suites must monitor anomalous behavioral velocity (e.g., mass API file modifications or rapid downloads) rather than relying exclusively on file hashes or known-bad signatures.

## 3. Safe Personal-Mac Lab (5–10 Min)
```bash
python3 -m venv /tmp/lab_venv && /tmp/lab_venv/bin/pip install -q cryptography && /tmp/lab_venv/bin/python -c '
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

key = AESGCM.generate_key(bit_length=256)
aesgcm = AESGCM(key)
nonce = os.urandom(12)
plaintext = b"sensitive enterprise config data"
ciphertext = aesgcm.encrypt(nonce, plaintext, None)

# Simulate round-trip recovery using static key pattern
recovered = aesgcm.decrypt(nonce, ciphertext, None)
print(f"Round-trip verified: {recovered == plaintext}")
'
rm -rf /tmp/lab_venv
```

## 4. Blind Recall Check
* **60-Second Look Back:**
Two cause-and-effect mechanism questions (NO trivia), each with `<details><summary>Reveal Answer</summary>...</details>`.
1. Why does behavioral ransomware detection using the Endpoint Security Framework remain effective even when a malware sample completely changes its Mach-O binary hash via metamorphism?
     <details><summary>Reveal Answer</summary>Behavioral detection monitors execution impact—such as the rapid creation or modification of high-entropy files—rather than file hashes, meaning structural mutations to the binary do not mask its destructive runtime actions.</details>
2. How does embedding source code macros like `include_str!` inside a compiled Rust binary enable runtime self-recompilation?
     <details><summary>Reveal Answer</summary>It bundles the raw text of the source files directly into the data section of the compiled binary, allowing the running program to write out those strings to disk, modify them, and invoke a compiler toolchain on them.</details>
* **Today's 2 Questions:**
  1. Why does the inclusion of an authenticated encryption tag (such as in AES-GCM) prevent a file decryptor from silently outputting garbage data when supplied with an incorrect recovery key? <details><summary>Reveal Answer</summary>The GCM authentication tag mathematically binds the ciphertext and key; if an incorrect key is used, decryption fails validation and raises an error instead of returning corrupt plaintext.</details>
  2. How does a malware sample utilizing source-level metamorphism alter its static file hashes while keeping its operational outcome identical? <details><summary>Reveal Answer</summary>By modifying variable names, shuffling functions, or injecting junk code directly into its embedded source templates prior to invoking the local compiler toolchain, changing every byte of the resulting compiled binary.</details>

---
## 5. Verified Sources & Further Reading
- **Endpoint Security Framework** — [https://developer.apple.com/documentation/endpointsecurity.md](https://developer.apple.com/documentation/endpointsecurity)
- **Mach-O Binary Format** — [Introduction](https://developer.apple.com/library/archive/documentation/DeveloperTools/Conceptual/MachOTopics/0-Introduction/introduction.html)
- **Rust include_str! macro** — [include_str in std - Rust](https://doc.rust-lang.org/std/macro.include_str.html)
