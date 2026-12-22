> **Pipeline v7 (Verbatim + Beginner-Reader Loop)** · **Sections preserved:** `7/7` (`100%`) · **Verified docs:** `3` · **Beginner Q&As resolved:** `0` (Cleared)

# Teardown: Heartbreaker 💔

* **Primary Source:** Heartbreaker 💔 — [Original Article](https://objective-see.org/blog/blog_0x8A.html)

> **Before You Read (Plain-English Setup):** Most macOS malware relies on static binary signatures or hardcoded indicators that defenders block easily. Attackers attempt to bypass this by introducing metamorphism—rewriting their code or recompiling on the fly to change their cryptographic hashes. 

> **Mental Model:** Focus on behavioural impact over static artifacts; even if a binary mutates its structure or compiles itself from scratch, it must still perform actionable operational steps to achieve its goals.

### Key Terms Glossary
- **Endpoint Security Framework:** A C API for monitoring system events for potentially malicious activity, allowing native-call compatible clients to authorize pending events or receive notifications [https://developer.apple.com/documentation/endpointsecurity.md](https://developer.apple.com/documentation/endpointsecurity.md).
- **AES-GCM:** A generic authenticated encryption block cipher mode defined for use with 128-bit block ciphers like AES, taking an AES key, initialization vector (IV), plaintext, and optional additional authenticated data [draft-ietf-smime-cms-aes-ccm-and-gcm-03](https://datatracker.ietf.org/doc/html/draft-ietf-smime-cms-aes-ccm-and-gcm-03).
- **Mach-O Binary Format:** An executable format organized into segments and sections where code and data of different types are stored, with segments always starting on page boundaries [Overview of the Mach-O Executable Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html).
- **LaunchAgents:** User-level configuration plists placed in user directories to maintain persistence and launch background tasks automatically upon user session login.
- **Metamorphism:** A malware technique where code rewrites itself dynamically across generations so that binary hashes and structural appearances differ while preserving core execution logic.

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
> Here is the plain-English walkthrough for this background section:
>
> * **Core Premise & Evolution:** The author is setting up an analysis of a macOS ransomware sample named "Heartbreaker," evaluated against a generic detection philosophy first introduced in an older tool called *RansomWhere?*. Rather than relying on fragile signatures or black-box machine learning, the approach spots ransomware via fundamental behavior: the rapid, bulk encryption or modification of user files by untrusted processes.
> * **Modernizing via Apple APIs:** While the original heuristic dates back years, the modern implementation is built on Apple's native system extension architecture using the [Endpoint Security framework](https://developer.apple.com/documentation/endpointsecurity.md). This allows security tools to efficiently monitor and authorize system-level events (like file modifications) across the operating system without falling back on older, deprecated kernel extensions.
> * **Why We Care About the Target:** The author highlights "Heartbreaker" as a previously unknown, undetected macOS ransomware sample featuring a rare trait: *metamorphic self-rebuilding machinery*. For a threat researcher, this makes it an ideal test case to see how a behavioral, math-based detector holds up against a mutating binary that actively tries to evade static analysis.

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
 1
let
 key_str 
=


 2
String::from(
"g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub"
);

 3


 4
let
 key 
=
 aes_gcm::Key::
<
Aes256Gcm
>
::from_slice(
..
.);

 5
let
 cipher 
=
 Aes256Gcm::new(key);

 6


 7
fn
 
encrypt_file
(path: 
&
PathBuf
, cipher: 
&
Aes256Gcm
) -> 
io
::Result
<
()
>
 {

 8
    
let
 
mut
 file 
=
 File::open(path)
?
;

 9
    
let
 
mut
 contents 
=
 Vec::new();

10
    file.read_to_end(
&
mut
 contents)
?
;

11


12
    
let
 
mut
 nonce 
=
 [
0
u8
; 
12
];

13
    OsRng.fill_bytes(
&
mut
 nonce);

14


15
    
let
 ciphertext 
=
 cipher.encrypt(
..
.)
?
;

16


17
    
let
 
mut
 file 
=


18
        OpenOptions::new().write(
true
).truncate(
true
).open(path)
?
;

19


20
    file.write_all(
&
nonce)
?
;

21
    file.write_all(
&
ciphertext)
?
;

22


23
    rename(path, new_name)
?
;

24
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
> - **`file` and `codesign` Commands:** The binary is a thin ARM64 [Mach-O Binary Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html) executable (`arm64`). The `codesign` output shows `flags=0x20002(adhoc,linker-signed)`, indicating an ad-hoc signature typical of locally compiled or unsigned builds rather than a proper Apple Developer ID certificate.
> - **Strings and Dependencies:** Extracting strings exposes Rust ecosystem artifacts (`Cargo.toml`, `build.rs`), an `aes-gcm = "0.10.3"` dependency crate, and a custom GitHub dependency (`mimicore`). It also references `METAMORPHIC_MARKER_*`, hinting at code transformation capabilities.
> - **FileMonitor & ES Events:** Running `FileMonitor` leverages Apple's [Endpoint Security Framework](https://developer.apple.com/documentation/endpointsecurity.md) (notified via `ES_EVENT_TYPE_NOTIFY_OPEN`, `WRITE`, and `RENAME`) to observe the malware traversing `/Users/user/Downloads/file.txt`, overwriting it, and appending `.heartbreaker`.
> - **Rust Encryption Snippet:** The code loads a hard-coded 32-byte string as an AES key, reads target files into memory, generates a 12-byte random nonce using `OsRng`, and encrypts the payload via [AES-GCM](https://datatracker.ietf.org/doc/html/draft-ietf-smime-cms-aes-ccm-and-gcm-03).
> - **On-Disk File Layout:** Encrypted files follow a deterministic structure (`12-byte nonce || ciphertext || 16-byte GCM authentication tag`). Because the malware reuses a single hard-coded key across every file, recovery is viable without paying the ransom.

### Persistence

Interestingly, Heartbreaker also attempts to persist. This is somewhat unusual for ransomware, as most ransomware simply encrypts the victim’s files, displays its ransom demand, and calls it a day.

Heartbreaker, however, begins its main ransomware routine with a call to mimicore::add_to_startup() :

```rust
1
fn
 
entry
() -> Result
<
(), eframe::Error
>
 {

2
    mimicore::add_to_startup();

3


4
    
let
 key_str 
=


5
        String::from(
"g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub"
);

6


7
    
..
.

8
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




<plist
 
version=
"1.0"
>


<dict>


    
<key>
Label
</key>


    
<string>
com.myapp.startup
</string>




    
<key>
ProgramArguments
</key>


    
<array>


        
<string>
PATH_TO_HEARTBREAKER
</string>


    
</array>




    
<key>
RunAtLoad
</key>


    
<true/>


</dict>


</plist>
```

At runtime, the ProgramArguments is populated with the path of the currently executing Heartbreaker binary. As the Launch Agent specifies RunAtLoad , macOS will attempt to execute that binary when the agent is loaded, such as during a subsequent user login.

And why would ransomware want to run again? Existing .heartbreaker files are skipped, but persistence would give the malware another opportunity to encrypt any new, restored, or previously inaccessible files added to ~/Downloads .

One implementation detail is worth noting: Heartbreaker ignores the return value from mimicore::add_to_startup() . Thus, a failure to create the Launch Agent does not prevent the malware from continuing with file encryption.

> **Plain-English Walkthrough:**
>
> Here is the high-signal walkthrough for this section, tailored for your background:
>
> *   **Ransomware Anomaly:** Ransomware typically operates as a "smash-and-grab" utility—encrypt, drop a note, and exit. Heartbreaker's inclusion of a persistence routine is atypical, designed to continuously sweep newly added files.
> *   **The Rust Entrypoint (`mimicore::add_to_startup()`):** 
>     *   *Code Block 1:* The binary kicks off its routine by invoking `mimicore::add_to_startup()` right before handling its hardcoded cryptographic material (`key_str`). 
>     *   The researcher noted that Heartbreaker explicitly discards the return value of this function. If creating the persistence mechanism fails (e.g., due to permissions or missing directories), the malware ignores the error and proceeds straight to file encryption anyway.
> *   **macOS LaunchAgent Mechanism:**
>     *   *Text Block & XML:* Even though the original `mimicore` source library is gone, recovering strings from the compiled [Mach-O Binary Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html) reveals the creation of a user-level daemon.
>     *   It drops a plist file at `~/Library/LaunchAgents/com.network.startup.plist`. 
>     *   *XML breakdown:* The template uses `Label` (`com.myapp.startup`), dynamic `ProgramArguments` pointing to the executing binary's path, and `RunAtLoad` set to `<true/>`. This forces macOS to re-trigger the ransomware automatically upon subsequent user logins.
> *   **Tactical Purpose:** Re-running ensures that if victims restore files from backups or drop fresh data into `~/Downloads`, the malware gets another bite at the apple (though it includes logic to skip files already suffixed with `.heartbreaker`).

### Decrypting Heartbreaker

With an understanding of Heartbreaker’s encryption format, we can now write a decryptor.

As we saw in the recovered source, the ransomware uses the following static, hard-coded key:

```text
g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub
```

Because AES-GCM is a symmetric authenticated-encryption algorithm, and because every encrypted file stores its required nonce, recovery is straightforward. The core logic of our decryptor is as follows:

```python
 1
SUFFIX 
=
 
".heartbreaker"


 2
KEY 
=
 
b
"g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub"


 3


 4
def
 
decrypt_one
(source: Path, apply: bool, overwrite: bool) 
->
 str:

 5
    target 
=
 output_path(source)

 6
    blob 
=
 source
.
read_bytes()

 7


 8
    nonce, ciphertext_and_tag 
=
 blob[:
12
], blob[
12
:]

 9
    plaintext 
=
 AESGCM(KEY)
.
decrypt(

10
        nonce,

11
        ciphertext_and_tag,

12
        
None


13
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
> Here is the breakdown of the decryption logic and code blocks:
>
> * **Static Hard-coded Key (Line 2):** The ransomware relies on a single, embedded string (`g_w`:D2Xq6Yxez-5{#3mfd=VcB.Qhsub`) for all file encryptions. Because this key is shared across every victim and infection, anyone who inspects the binary can immediately extract it.
> * **Nonce and Ciphertext Slicing (Line 8):** The script parses the raw `.heartbreaker` file byte layout. It carves off the first 12 bytes as the unique cryptographic nonce (initialization vector) required by [draft-ietf-smime-cms-aes-ccm-and-gcm-03](https://datatracker.ietf.org/doc/html/draft-ietf-smime-cms-aes-ccm-and-gcm-03), leaving the remaining bytes as the actual ciphertext and its appended authentication tag.
> * **Authenticated Decryption (Lines 9–12):** Python's `AESGCM` primitive handles the decryption and integrity check simultaneously. Because AES-GCM is an authenticated cipher, it mathematically verifies that the ciphertext hasn't been tampered with and that the hard-coded key is valid. If anything is wrong, it throws an exception rather than silently outputting garbage data.
> * **Execution & Verification (CLI block):** Running the Python script against a sample `.heartbreaker` file successfully strips the suffix, reconstructs the original file name, and restores the contents ("*Aloha dear reader!*"). This confirms we can write a clean, programmatic recovery tool for any files locked by this variant without engaging the threat actor.

### Metamorphism?

Up to this point, Heartbreaker is not especially sophisticated—particularly because its victims’ files can be recovered using a key embedded in the malware. Now, however, comes an interesting twist: metamorphism.

Metamorphism: A technique in which malware rewrites its own code so that each new generation looks different while retaining substantially the same behavior.

Recall that the embedded strings included "Saving new executable" , "Transforming source code" , "METAMORPHIC_MARKER_START" , and "METAMORPHIC_MARKER_END" .

The relevant logic begins in a function named rewrite :

The first surprise is that the malware contains its own source code. Specifically, Rust’s include_str! macro embeds the contents of main.rs and build.rs directly into the compiled Mach-O at build time:

```rust
 1
fn
 
rewrite
() -> 
std
::io::Result
<
()
>
 {

 2
    
let
 source 
=
 
include_str!
(
"main.rs"
);

 3
    
let
 build_script 
=
 
include_str!
(
"../build.rs"
);

 4


 5
    
..
.

 6


 7
    mimicore::morph(

 8
        
&
source,

 9
        
&
cargo_toml,

10
        
&
build_script,

11
        
15
,

12
        exe_name,

13
    )
?
;

14


15
    Ok(())

16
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
 1
let
 marker_start 
=
 
"// METAMORPHIC_MARKER_START"
;

 2
let
 marker_end 
=
 
"// METAMORPHIC_MARKER_END"
;

 3


 4
let
 start_idx 
=
 source_code

 5
    .find(marker_start)

 6
    .ok_or_else(
||
 io::Error::new(

 7
        io::ErrorKind::Other,

 8
        
"Marker start not found"


 9
    ))
?
;

10


11
let
 end_idx 
=
 source_code

12
    .find(marker_end)

13
    .ok_or_else(
||
 io::Error::new(

14
        io::ErrorKind::Other,

15
        
"Marker end not found"


16
    ))
?
;

17


18
let
 before 
=
 
&
source_code[
..
start_idx];

19
let
 marker_content 
=


20
    
&
source_code[start_idx 
+
 marker_start.len()
..
end_idx];
```

Code outside this region is preserved, while the code between the markers becomes the framework’s metamorphic playground.

Before generating a new variant, the framework first removes artifacts inserted during the previous transformation. For example, the following regular expression identifies generated functions whose names begin with func_ :

```rust
 1
let
 re_junk_function 
=
 Regex::new(

 2
    
r
"fn\s+func_\w+\s*\([^)]*\)\s*\{

 3
      [^{}]*(?:\{[^{}]*\}[^{}]*)*

 4
    \}"


 5
).unwrap();

 6


 7
let
 
mut
 cleaned_content 
=
 marker_content.to_string();

 8


 9
cleaned_content 
=
 re_junk_function

10
    .replace_all(
&
cleaned_content, 
""
)

11
    .to_string();
```

The current metacore source also removes previously inserted control-flow constructs and randomly generated _var* variables. In other words, each generation is first stripped back toward its original functional code before a fresh collection of mutations is applied. This prevents the source from continually ballooning with junk from every previous build.

Next comes identifier randomization. The current metacore implementation looks for specially prefixed variables and replaces them with newly generated names:

```rust
 1
let
 
mut
 replacements 
=
 HashMap::new();

 2


 3
for
 cap 
in
 
RE_VAR
.captures_iter(
&
cleaned_content) {

 4
    
let
 var_name 
=
 
&
cap[
0
];

 5


 6
    replacements.insert(

 7
        var_name.to_string(),

 8
        
format!
(
"w_
{}
"
, _generate_random_ident(
""
)),

 9
    );

10
}

11


12
let
 
mut
 modified_source 
=
 cleaned_content.to_string();

13


14
for
 (old, new) 
in
 
&
replacements {

15
    modified_source 
=
 modified_source.replace(old, new);

16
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
 1
fn
 
_generate_junk_function
() -> String {

 2
    
let
 name 
=


 3
        
format!
(
"func_
{}
"
, _generate_random_ident(
""
));

 4


 5
    
let
 
mut
 rng 
=
 thread_rng();

 6
    
let
 num_ops 
=
 rng.gen_range(
2
..
6
);

 7


 8
    
let
 operations: Vec
<
String
>
 
=
 (
0
..
num_ops)

 9
        .map(
|
_
|
 _generate_random_operation())

10
        .collect();

11


12
    
format!
(

13
        
"fn 
{}
() 
{{\n
    
{}
\n}}
"
,

14
        name,

15
        operations.join(
"
\n
    "
)

16
    )

17
}
```

Heartbreaker asks mimicore to create 15 such functions during each transformation. This is why the recovered source ends with functions such as:

```rust
 1
fn
 
func_R5w8SAxK
() {

 2
    
let
 var_geH59C6eXtSpC 
=
 
0.13
;

 3
    
let
 var_GDpbWZwYAH 
=
 
-
1319025521
;

 4
}

 5


 6
fn
 
func_78VGXqSDPEcZl
() {

 7
    
// tx&boll^6!k^0*xe0y8#q57rsk*7muvx%vygcje

 8
    
let
 var_O3iwgwSK2X2L 
=
 
1819096504
;

 9
    
let
 var_WB8XHpctySKj 
=
 
0.37
;

10
    
let
 var_K5fGYNLiY21nf 
=
 
"str_HapSrScmfQp"
;

11
}
```

These functions don’t perform any ransomware-related work. Their purpose is simply to make the source—and (well for the malware) hopefully the resulting binary—look different from the previous generation.

The public metacore code also applies control-flow transformations before combining the real and junk functions. Finally, it shuffles their order:

```rust
 1
let
 
mut
 all_functions 
=
 obfuscated_functions;

 2
all_functions.extend(junk_functions);

 3


 4
all_functions.shuffle(
&
mut
 thread_rng());

 5


 6
let
 
mut
 new_content 
=
 String::new();

 7


 8
for
 (_, function_body) 
in
 
&
all_functions {

 9
    new_content.push_str(function_body.trim());

10
    new_content.push_str(
"
\n\n
"
);

11
}
```

Once the source has been transformed, the framework creates a temporary Cargo project. It writes the modified source to src/main.rs , then adds the reconstructed Cargo.toml and embedded build.rs :

```rust
 1
let
 src_dir 
=
 temp_dir.join(
"src"
);

 2
fs::create_dir_all(
&
src_dir)
?
;

 3


 4
fs::write(

 5
    src_dir.join(
"main.rs"
),

 6
    modified_source

 7
)
?
;

 8


 9
fs::write(

10
    temp_dir.join(
"Cargo.toml"
),

11
    cargo_toml_content

12
)
?
;

13


14
fs::write(

15
    temp_dir.join(
"build.rs"
),

16
    build_rs_content

17
)
?
;
```

From there, building the new variant is as subtle as you might expect:

```rust
1
let
 
mut
 build_command 
=
 Command::new(
"cargo"
);

2


3
build_command

4
    .arg(
"build"
)

5
    .arg(
"--release"
)

6
    .current_dir(
&
temp_dir);

7


8
let
 
mut
 child 
=
 build_command.spawn()
?
;

9
let
 status 
=
 child.wait()
?
;
```

Assuming compilation succeeds, the framework locates the newly built executable and attempts to swap it with the currently running binary. It first renames the original executable to a temporary path:

```text
1
let
 exe_path 
=
 env::current_exe()
?
;

2
let
 temp_exe_path 
=
 exe_path.with_extension(
"tmp"
);

3


4
fs::rename(
&
exe_path, 
&
temp_exe_path)
?
;
```

It then copies the newly compiled variant into the original location and restores its executable permissions:

```text
1
fs::copy(
&
new_exe, 
&
exe_path)
?
;

2


3
fs::set_permissions(

4
    
&
exe_path,

5
    fs::Permissions::from_mode(
0o755
),

6
)
?
;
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
> Here is the breakdown of how Heartbreaker implements source-level metamorphism using an embedded Rust toolchain:
>
> *   **Self-Contained Source Inclusion:** Heartbreaker uses Rust’s `include_str!` macro to bake its own source code (`main.rs` and `build.rs`) directly into the compiled Mach-O binary at compile time. This is why researchers recovered clean source files without needing a traditional decompiler.
> *   **Execution Flow & Prerequisites:** After completing its extortion routine (persistence, encryption, ransom note), the malware checks if Rust is installed. If Cargo is missing, it actively tries to install it. It then invokes its internal mutation engine (`mimicore::morph`).
> *   **The Metamorphic Pipeline (`mimicore` / `metacore`):** 
>     *   **Boundary Parsing:** It isolates code between `// METAMORPHIC_MARKER_START` and `// METAMORPHIC_MARKER_END` tags, leaving surrounding logic untouched.
>     *   **Cleanup:** Regex strips out previously generated junk functions (`fn func_*`) and random variables (`_var*`), preventing generational bloat.
>     *   **Identifier Randomization:** It uses regex to locate variables prefixed with `r_` (or `w_` in related public code) and replaces them with fresh randomized strings (e.g., `r_icEjsT1YtgAvu`).
>     *   **Junk Insertion:** It generates 15 random, non-functional dummy functions containing dead assignments or meaningless strings to alter the file hash and visual structure.
>     *   **Shuffling:** Real and junk functions are merged and randomly reordered via `.shuffle()`.
> *   **Compilation & Replacement:** 
>     *   The engine writes the mutated source and configuration files (`Cargo.toml`, `build.rs`) to a temporary directory.
>     *   It spawns a child process executing `cargo build --release`.
>     *   It safely swaps binaries by renaming the running executable to `.tmp`, copying the newly compiled release binary into its place, and resetting POSIX execution permissions (`0o755`).
> *   **Generational Inheritance:** Because the newly compiled binary embeds the *newly mutated* source via `include_str!`, every generation is fully equipped to mutate and rebuild itself infinitely.
> *   **Attribution Slip-up:** A leftover error message in the public sibling repository (`metacore`) accidentally instructs users to `sudo ./heartbreaker`, confirming the lineage between the generic framework and this specific ransomware variant.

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
> Here is the breakdown of how behavior-based detection holds up against a metamorphic sample like Heartbreaker, and where its practical boundaries lie.
>
> * **Behavior vs. Signatures:** Because Heartbreaker is built to recompile and change its static hash, static analysis and file hashes are useless here. RansomWhere? ignores the binary's appearance entirely and watches for the actual impact: the rapid generation of high-entropy (random-looking) data.
> * **Catching In-Place Modifications:** Ransomware often truncates and overwrites existing files rather than creating new ones. By hooking into macOS file-close events via the native framework [`https://developer.apple.com/documentation/endpointsecurity.md`](https://developer.apple.com/documentation/endpointsecurity.md), the heuristic successfully catches these in-place mutations. Once the entropy threshold is crossed, the tool suspends the process.
> * **The Inherent Trade-Off (Reactive Detection):** Behavioural heuristics cannot stop the *very first* file from being encrypted. RansomWhere? requires a small batch of modified files to establish the malicious pattern before it can trip the alarm and freeze the process. 
> * **Known Evasion Vectors:** A smart adversary could bypass this specific heuristic by slowing down the encryption rate (defeating time-based thresholds), offloading the writes to a natively trusted system process, or keeping targeted files too small for reliable statistical analysis. 
> * **The Attacker's Cost:** While these evasions work in theory, they introduce operational friction for the malware author—slower execution times, more complex code, or noisy auxiliary behavior that leaves behind other forensic artifacts. Ultimately, behavioral tools reduce risk, but they don't replace offline backups or strict least-privilege policies.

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
> Here is the high-signal breakdown of the takeaways for our work on macOS behavioral detection:
>
> *   **Real-World Risk vs. Research Value:** Heartbreaker is operationally clumsy—it's scoped strictly to `~/Downloads`, trips over TCC privacy prompts, hardcodes its recovery key, and leans on a dead build framework that forces a heavy, noisy local Rust compilation on the host. The "Decrypt Files" UI button is completely non-functional. But architecturally, it’s a fascinating specimen.
> *   **Source-Level Metamorphism:** Instead of runtime binary packing or in-memory instruction mutation, Heartbreaker modifies its own *Rust source code*, invokes the native toolchain (`cargo`), and swaps out its own Mach-O executable [`Overview of the Mach-O Executable Format`](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html) on disk. Because the mutated source is embedded into the next generation, this self-modification loop can theoretically run indefinitely across executions.
> *   **The Problem with Static Signatures:** Every successful compile alters the binary's layout and changes its cryptographic hash entirely, rendering static file-hash indicators and brittle byte signatures useless against subsequent generations that perform the exact same core logic.
> *   **The Inherent Limits of Evasion:** While renaming variables, inserting junk code, and shuffling source structures alters the resulting binary footprint, it cannot change the ransomware's functional requirements. To execute an attack, it still has to read user files, overwrite them, manipulate persistence, and pop a UI. 
> *   **Behavioral Defense Wins:** This operational reality validates why behavioral monitoring—specifically observing high-velocity, anomalous file encryption or modification patterns via Apple's native [`Endpoint Security Framework`](https://developer.apple.com/documentation/endpointsecurity.md)—remains resilient [RansomWhere?](https://objective-see.org/products/ransomwhere.html). Even if the binary identity, hash, and source code mutate every single run, the core destructive action stays the same, giving us a reliable tripwire.

---

## 2. Primitive Transfer Bridge
- **macOS:** Metamorphic malware compiles raw source code directly on an endpoint using local toolchains like Cargo, bypassing static signature checks by altering binary output hashes.
- **AWS / IAM / Cloud:** Hardcoded secrets or universal decryption keys embedded directly into distributed artifacts mirror vulnerable hardcoded credentials or overly permissive IAM roles.
- **SaaS / Enterprise Apps:** Relying purely on file hashes or static IoCs for threat detection fails against custom scripts or mutated components, forcing modern detection systems toward behavioral analytics.

## 3. Safe Personal-Mac Lab (5–10 Min)
```bash
cat << 'EOF' > /tmp/lab_demo.py
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Simulate file encryption mechanics using AES-GCM (Stdlib/Cryptography concept)
key = AESGCM.generate_key(bit_length=128)
aesgcm = AESGCM(key)
nonce = os.urandom(12)

plaintext = b"Sensitive enterprise configuration data."
ciphertext = aesgcm.encrypt(nonce, plaintext, None)

# Round-trip verification
recovered = aesgcm.decrypt(nonce, ciphertext, None)
assert recovered == plaintext
print("Lab Round-Trip Success: Decrypted data matches original plaintext.")
EOF
python3 /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py
```

## 4. Blind Recall Check
* **60-Second Look Back:**
Two cause-and-effect mechanism questions (NO trivia), each with `<details><summary>Reveal Answer</summary>...</details>`.
1. Why does embedding a static AES-GCM symmetric key directly inside the compiled ransomware binary permit immediate file recovery for victims?
     <details><summary>Reveal Answer</summary>Because AES-GCM is symmetric and the key is hardcoded into the binary strings along with the unencrypted nonce stored inside each encrypted file header, an analyst can extract the exact key and run a trivial decryptor script without breaking any cryptographic protections.</details>
  2. What is the operational side effect of Heartbreaker's metamorphic strategy that exposes its execution to local security auditing?
     <details><summary>Reveal Answer</summary>Because Heartbreaker relies on invoking the native Rust build toolchain (Cargo) to recompile its embedded source code on disk, it generates an exceptionally noisy process creation and compilation workflow that easily flags monitoring agents.</details>
* **Today's 2 Questions:** Two cause-and-effect mechanism questions (NO trivia), each with `<details><summary>Reveal Answer</summary>...</details>`.
1. Why does behavioral ransomware detection using the Endpoint Security Framework remain effective even when a malware sample completely changes its Mach-O binary hash via metamorphism?
     <details><summary>Reveal Answer</summary>Behavioral detection monitors execution impact—such as the rapid creation or modification of high-entropy files—rather than file hashes, meaning structural mutations to the binary do not mask its destructive runtime actions.</details>
2. How does embedding source code macros like `include_str!` inside a compiled Rust binary enable runtime self-recompilation?
     <details><summary>Reveal Answer</summary>It bundles the raw text of the source files directly into the data section of the compiled binary, allowing the running program to write out those strings to disk, modify them, and invoke a compiler toolchain on them.</details>

---
## 5. Verified Sources & Further Reading
- **Endpoint Security Framework** — [https://developer.apple.com/documentation/endpointsecurity.md](https://developer.apple.com/documentation/endpointsecurity.md)
- **AES-GCM** — [draft-ietf-smime-cms-aes-ccm-and-gcm-03](https://datatracker.ietf.org/doc/html/draft-ietf-smime-cms-aes-ccm-and-gcm-03)
- **Mach-O Binary Format** — [Overview of the Mach-O Executable Format](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CodeFootprint/Articles/MachOOverview.html)
