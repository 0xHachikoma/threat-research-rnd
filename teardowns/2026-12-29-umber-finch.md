# Umber Finch 🐦

objective-see.org · [read original ↗](https://objective-see.org/blog/blog_0x8B.html)

---

> **Context:** Anthropic briefly tested an anti-fraud device-fingerprinting component called "Umber Finch" in Claude Desktop to spot account farms and resale operations.

> **Mental Model:** A security researcher with a macOS and SaaS background reverse-engineers Claude's client-side JavaScript to determine what telemetry data was collected from Mac users.

### Key Terms Glossary
- **Claude Desktop:** A desktop application built on the Electron framework that allows users to interact with the Claude AI assistant (Electron).
- **Electron:** A popular open-source framework used to build cross-platform desktop applications using web technologies like JavaScript, HTML, and CSS (Electron).
- **Device-Fingerprinting:** The practice of collecting hardware, software, and configuration details from a user's device to create a unique profile for identification or fraud prevention.
- **JavaScript:** A high-level programming language used extensively in web browsers and Electron applications to implement client-side logic and application behavior.
- **WebAssembly:** A binary instruction format designed as a portable target for the compilation of high-level languages, allowing near-native performance in web and Electron environments (WebAssembly).
- **Reverse Engineering:** The process of analyzing a compiled or obfuscated software artifact to understand its underlying architecture, data flows, and operational logic.

### Introduction

![Umber Finch 🐦](https://objective-see.org/images/blog/blog_0x8B/preview.png)

Umber Finch 🐦

Reverse engineering Claude Desktop’s anti-fraud code on macOS

Patrick Wardle · December 28, 2026

The **Objective-See Foundation** is supported by:

### Background

Over the holidays, a rather explosive [post](https://x.com/WildVariable01/status/2137028909870858703) started making the rounds on X. It certainly caught our attention (thanks, Andy!).

The gist? Anthropic had quietly embedded a device-fingerprinting component, dubbed **Umber Finch**, into Claude Desktop. On *Windows*, it was reportedly capable of collecting hardware identifiers, enumerating network interfaces and listening ports, inspecting antivirus settings, and even counting keyboard and mouse events. Oh, and part of its logic was encrypted.

As I was wrapping up this post, [**Anthropic published its response**](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude). They’d been trying to spot account farms and people reselling access to Claude. They’ve since turned the test off for everyone.

According to Anthropic, the test ran from December 15 to 27, 2026, and reached fewer than 10% of Free, Pro, Max, and Ultra accounts using Claude Desktop. Team and Enterprise accounts were excluded.

So, what did they collect? Well, it varied by device, but the list includes hardware serial numbers (hashed locally), disk encryption status, and whether a VPN or proxy was in use. Anthropic says the test didn’t read users’ chats, documents, or anything they typed.

What caught my eye, though, was this little tidbit.

> ...this code was broader than the test required, and could have allowed for access to data that we did not collect.

Here’s how Anthropic’s Addy Osmani had initially responded on X.

Here at the Objective-See Foundation, we’ve spent quite a bit of time poking around in AI agents and assistants.

At the most recent [#OBTS](https://objectivebythesea.org/v9/), I detailed vulnerabilities in both Meta’s Muse and OpenAI’s ChatGPT that allowed a local, *unprivileged* attacker to hijack either agent.

For example, by exploiting a vulnerability in Muse on my *Mac*, I could even task Muse running on my *iPhone* with doing “fun” things, such as reporting its location and scanning for nearby Bluetooth devices. I didn’t have any HomeKit accessories set up, but Muse was happy to list the commands it supported. Yikes!

![Figure](https://objective-see.org/images/blog/blog_0x8B/1.png)

VIDEO

[![Watch demo video on YouTube](https://img.youtube.com/vi/bk4Bvt2Bk6I/hqdefault.jpg)](https://www.youtube.com/watch?v=bk4Bvt2Bk6I)

[TODO: Hack AI (Slides)](https://objectivebythesea.org/v9/talks/OBTS_v9_pWardle.pdf)

That research focused on what we could *coerce* these agents into doing. But what were they up to *of their own accord*?

A [technical analysis of Umber Finch](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/device-check-umber-finch-conclusions.md) circulating with the X post answered quite a few of my questions. The author had managed to capture a server-issued grant, *decrypt* the embedded payload, and run it offline …on *Windows*.

One of the questions left unanswered? “以及 macOS 上是否完全同机制” (i.e. *"…and whether macOS uses exactly the same mechanism."*)

Well, as we’re rather fond of Macs here at Objective-See, we figured we’d take a look.

- Our analysis of Claude Desktop `19.39161.1` is entirely static. Without a grant from Anthropic’s servers, I couldn’t decrypt the payload. Luckily for us, quite a bit of Umber Finch is sitting there in plain old JavaScript!
- Our analysis was greatly aided by AI. I used Codex to help untangle the minified JavaScript, trace calls into the native code, and compare the two versions of Claude Desktop. It also helped edit this post.

> **Analyst Notes (Under the Hood):**
>
> Anthropic removed the Umber Finch anti-fraud component after testing, which collected hashed hardware identifiers and device state on macOS and Windows (general reasoning, verify).

### Triaging Umber Finch

Does your copy of Claude Desktop even ship with Umber Finch? As Claude is an Electron app, a quick `grep` of its `app.asar` archive for the name of the encrypted payload is a good place to start.

```bash
% OLD=~/Downloads/Claude.app/Contents
% NEW=/Applications/Claude.app/Contents

% plutil -extract CFBundleShortVersionString raw "$OLD/Info.plist"
19.39161.1

% LC_ALL=C grep -aoF 'umber-finch.bin' "$OLD/Resources/app.asar"
umber-finch.bin
umber-finch.bin

% plutil -extract CFBundleShortVersionString raw "$NEW/Info.plist"
20.3155.2

% LC_ALL=C grep -aoF 'umber-finch.bin' "$NEW/Resources/app.asar"
```

Two matches in `19.39161.1`. Why *two*? One is the filename in the archive’s header. The other is a reference to the file in the JavaScript responsible for loading it.

And in `20.3155.2`, the *stable* release in which Anthropic says it removed the code? Nada.

I went back and checked the archive’s contents. Sure enough, the payload was gone. I also couldn’t find the Umber Finch references I’d seen in the JavaScript or in either of the native modules, `claude-native-binding.node` and `swift_addon.node`.

Does finding `umber-finch.bin` mean you were part of the experiment? Nope. It tells you that your copy of Claude shipped with it.

Back to `19.39161.1`. Let’s extract the payload and the two JavaScript files of interest.

```bash
% ASAR="$OLD/Resources/app.asar"

% npx @electron/asar extract-file "$ASAR" resources/umber-finch.bin

% file umber-finch.bin
umber-finch.bin: data

% npx @electron/asar extract-file "$ASAR" .vite/build/index.chunk-nracrcbm.js

% npx @electron/asar extract-file "$ASAR" \
    .vite/build/heavy-work-worker/heavyWorkWorker.js
```

Amusingly, embedded in both JavaScript files is a string describing Umber Finch’s raison d’être, along with a few words of discouragement for those of us inclined to reverse engineer it.

```bash
% grep -l 'Anti-fraud code' *.js
heavyWorkWorker.js
index.chunk-nracrcbm.js

% grep -o 'Anti-fraud code[^"]*' index.chunk-nracrcbm.js
```

> Anti-fraud code that belongs to Anthropic. It helps tell fake and stolen Claude accounts from real ones. A write-up of these checks works as a fraud evasion guide: it helps bypass bot detection, forge devices, mass-create fake accounts and take over real ones. Decrypting, hooking or tracing this code in order to get around it is defense evasion and anti-bot bypass, as used for credential stuffing and session hijacking.

Noted. 😅

We’ll spend most of our time in five files.

| File | What’s in it |
| --- | --- |
| `resources/umber-finch.bin` | The encrypted payload |
| `index.chunk-nracrcbm.js` | Code to collect device information, assemble a report, and submit it to Anthropic |
| `heavyWorkWorker.js` | The WebAssembly loader and code that can encrypt part of the worker’s output |
| `claude-native-binding.node` | Native functions including `umberFinchAsk()`, `umberFinchNow()`, and the hardware-backed key routines |
| `swift_addon.node` | Code to request an Apple DeviceCheck token |

> **Analyst Notes (Under the Hood):**
>
> Electron application archives (`app.asar`) can be inspected using standard extraction utilities to identify bundled anti-fraud modules like `umber-finch.bin` and native node bindings.

### The Encrypted Payload

```bash
% stat -f '%z bytes' umber-finch.bin
191337 bytes

% shasum -a 256 umber-finch.bin
141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429  umber-finch.bin

% xxd -l 32 umber-finch.bin
00000000: 0000 d1e2 48ec b95a c644 5c91 7c5b 7c2d  ....H..Z.D\.|[|-
00000010: 74fe 6ece 1ec3 01ec 8392 9c67 1a98 3bf7  t.n........g..;.
```

What’s up with those first four bytes? `0x0000D1E2` …a size perhaps?

In `heavyWorkWorker.js` we find a function named `Lde`. Here’s the relevant snippet, with a few variables renamed for readability.

```javascript
async function Lde(file, key) {
    let plaintext;

    for (let offset = 0; !plaintext && offset < file.length;) {
        let end = offset + 4 + file.readUInt32BE(offset);

        plaintext = Ide(file.subarray(offset + 4, end), key);
        offset = end;
    }

    if (!plaintext)
        throw tB("locked");

    // ...
}
```

Sure enough, the first four bytes specify a length, stored as a big-endian integer. But `0xD1E2` is only 53,730 bytes, whereas our file is 191,337 bytes. What gives?

Note the `for` loop. Turns out our file contains *three* length-prefixed records.

| Record | Offset of length field | Record length (bytes) |
| --- | --- | --- |
| 1 | `0x00000` | 53,730 |
| 2 | `0x0D1E6` | 62,293 |
| 3 | `0x1C53F` | 75,302 |

Add in the three four-byte length fields and voilà, 191,337 bytes.

The loop stops as soon as `Ide()` successfully decrypts a record. A quick peek at `Ide()` reveals the use of AES-256-GCM, with a 12-byte initialization vector and a 16-byte authentication tag. And the key? Tracing back to `Hde()`, the caller of `Lde()`, confirms it comes from the server-issued grant.

The remainder of `Lde()` expects a length-prefixed JSON header followed by a WebAssembly module, which it then instantiates.

Without the key, that’s about as far as we can get with `umber-finch.bin`. But remember that *other* JavaScript file we extracted?

> **Analyst Notes (Under the Hood):**
>
> Umber Finch uses AES-256-GCM with a server-issued grant to decrypt length-prefixed WebAssembly payloads embedded within the archive.

### Collecting Device Information

Within `index.chunk-nracrcbm.js` we find an object named `D` containing a rather extensive collection of functions. Though each is assigned a rather cryptic identifier (`d1`, `d2`, etc.), in most cases its purpose is readily apparent.

For example, consider the following slightly reformatted and annotated snippet.

```javascript
var D = {
    // macOS version
    d1: () => /^[\d.]+/.exec(process.getSystemVersion())?.[0],

    // Architecture of the running process
    d3: () => process.arch,

    // Running under Rosetta?
    d4: () => r.app.runningUnderARM64Translation ?? false,

    // Number of logical CPUs
    d6: () => s.default.cpus().length,

    // Physical memory (MiB)
    d7: () => Math.round(s.default.totalmem() / 2**20),

    // Primary display's color depth
    d12: () => r.screen.getPrimaryDisplay().colorDepth,

    // System uptime (minutes)
    d13: () => Math.floor(s.default.uptime() / 60),

    // ...
};
```

If you’re counting, there are 31 entries in `D`. On macOS, `O()` adds two more, and elsewhere in the same file we find another four. All told, 37 fields.

So, what could Anthropic learn about my Mac? Well, that depends on what they asked for. A function named `A` combines the entries in `D` with those returned by `O()`, then selects just the ones requested by the server.

Several items on Anthropic’s list are easy enough to spot. For example, `d1` gives us the macOS version, `d5` the CPU model, `d7` the amount of RAM, and `d8` the GPU IDs. We also find code to report the dimensions and refresh rates of my displays, roughly how long I’ve been idle, and whether my screen is locked.

And yes, if requested, Umber Finch could count keyboard and mouse events in Claude’s main web view for five seconds (`d176` and `d177`). The handler counts key-down events without recording *which* keys I pressed.

Here’s how the JavaScript divvies up those 37 fields. Passing a value to the worker doesn’t tell us whether it ends up in the report.

**`facts` (included directly in the report)**

| Field | Information collected if requested |
| --- | --- |
| `d1` | macOS version |
| `d2` | macOS build number (`ProductBuildVersion`), falling back to `unknown` |
| `d3` | Architecture of the running process |
| `d4` | Whether Claude is running under Rosetta |
| `d5` | CPU model, omitted when running under Rosetta |
| `d6` | Number of logical CPUs |
| `d7` | Physical memory in MiB |
| `d8` | Vendor and device IDs for up to four GPUs, if hardware acceleration is on |
| `d9` | Driver version for the active GPU (otherwise the first GPU), if hardware acceleration is on |
| `d11` | Up to eight displays, including dimensions, rounded refresh rate, scale (capped at 200%), and whether each is internal or external |
| `d12` | Color depth of the primary display, in bits per pixel |
| `d13` | System uptime in whole minutes |
| `d18` | System locale |
| `d19` | Country code associated with the user’s locale |
| `d20` | Up to four preferred system languages |
| `d21` | Time zone |
| `d22` | Whether the Mac is running on battery power |
| `d23` | Estimated idle time in minutes (under 1, 1 to under 10, 10 to under 60, or at least 60) |
| `d24` | Whether Claude considers the screen locked |
| `d29` | Launch location (translocated, Applications folder, or elsewhere) |
| `d40` | Whether the process’s real user ID is zero (root) |
| `d59` | Capacity of the filesystem containing the home directory, rounded to the nearest decimal GB |
| `d68` | Whether Claude’s session is off the console, if known |

**`given` (passed to the worker if a grant is available)**

| Field | Information collected if requested |
| --- | --- |
| `d10` | Whether hardware acceleration is off or GPU compositing is disabled or software-based |
| `d25` | Three flags indicating whether DevTools are allowed, whether they’re open in any of Claude’s web views, and whether the Node.js inspector is active |
| `d28` | Whether Claude recorded a reason to disable local pairing or its user data directory is outside the expected locations |
| `d31` | Claude’s check for Electron `safeStorage` availability (`os` or `none` in this build) |
| `d130` | Whether Chromium has reported a successful certificate check for a Claude or Anthropic domain with a root CA outside its known set |
| `d222` | Whether Claude was automatically opened at login |
| `d223` | A short-lived Apple DeviceCheck token or a status code |
| `d224` | Claude Desktop version |
| `d225` | Whole hours since the source commit identified in Claude’s build metadata |
| `d226` | Process uptime in milliseconds when Claude began loading its main JavaScript bundle |

**Four additional fields handled separately**

| Field | What the code does when requested and available |
| --- | --- |
| `d39` | Returns a public key and signature, or an error status |
| `d129` | Status of a retrieved or newly generated 16-byte random identifier. The worker gets the identifier separately |
| `d176` | Counts key-down, mouse-down, mouse-move, and mouse-wheel events |
| `d177` | Groups key-down and mouse-down events into three counters using the return value of `umberFinchNow()` |

> **Analyst Notes (Under the Hood):**
>
> JavaScript-based telemetry collectors aggregate system properties ranging from OS versions and hardware specs to ephemeral UI metrics like window focus and input event counts.

### A Closer Look at the Native Code

Several of Umber Finch’s checks take us out of JavaScript and into a Mach-O binary named `claude-native-binding.node`. Take `d68`, for example.

```javascript
d68: () => {
    let e = t.zwn()?.readMacSessionState()?.onConsole;
    return e === void 0 ? void 0 : !e;
}
```

As the library is already unpacked, we can take a quick peek at its imports.

```bash
% cd ~/Downloads/Claude.app/Contents/Resources/app.asar.unpacked
% NATIVE=node_modules/@ant/claude-native/claude-native-binding.node

% nm -arch arm64 -u "$NATIVE" | grep CGSessionCopyCurrentDictionary
_CGSessionCopyCurrentDictionary
```

Disassembling the ARM64 slice, we can trace `readMacSessionState()` to a call to `CGSessionCopyCurrentDictionary()`. One of the strings used to look up a value in the returned dictionary is `kCGSSessionOnConsoleKey`.

And no, that extra `S` isn’t a typo …at least on my part. Take a peek at Apple’s `CGSession.h`.

```c
#define kCGSessionOnConsoleKey    CFSTR("kCGSSessionOnConsoleKey")
```

Back in the JavaScript, note the `!`. If the session is on the console, `d68` is `false`.

Now, other parts of Claude use this same library, so we can’t simply attribute everything in the output of `nm` to Umber Finch.

In `heavyWorkWorker.js`, we find a callback named `ask` that invokes `umberFinchAsk()`. Following the calls from there, we can see which APIs the encrypted code *could* use. I’ve included a few of the call sites in the ARM64 slice of version `19.39161.1` should you want to follow along.

| Call site | API | What it can retrieve |
| --- | --- | --- |
| `0x205c14` | `sysctlbyname()` | The value of a named system parameter |
| `0x205f54` | `CGGetActiveDisplayList()` | A list of active displays |
| `0x206428` | `statfs()` | Information about a mounted filesystem |
| `0x206f18` | `proc_pidinfo()` | Information about a process |
| `0x207164` | `IORegistryEntrySearchCFProperty()` | The value of a property in the I/O Registry |
| `0x2072e4` | `getxattr()` | The value of a file’s extended attribute |
| `0x360804` | `getifaddrs()` | Network interfaces and their associated addresses |

Take `IORegistryEntrySearchCFProperty()`. One of the many things you can look up in the I/O Registry is a Mac’s serial number.

Anthropic now lists hardware serial numbers amongst the identifiers it collected and says it hashed them locally. Did Umber Finch ask for my Mac’s serial number? Well, here we run smack into that pesky encrypted blob again. Anthropic says the data varied by device, and we can’t tell which I/O Registry properties, if any, the encrypted code requested on macOS.

> **Analyst Notes (Under the Hood):**
>
> Native Mach-O bindings (`.node`) leverage low-level macOS APIs such as CoreGraphics session dictionaries, `sysctlbyname`, and I/O Registry functions to extract device telemetry beyond standard JavaScript capabilities.

### Identifying the Device

Of course, if you simply want to know whether you’ve seen the same Mac before, do you even need its serial number?

Take `d39`, for example. Here’s the success case, with a few variables renamed and constants substituted for readability.

```javascript
let {publicKeySpki} = await native.hardwareKeyGetOrCreate("umber-finch");
let signature = await native.hardwareKeySign("umber-finch", digest);

return {
    n: "d39",
    s: 1,
    p: publicKeySpki.toString("base64"),
    g: signature.toString("base64")
};
```

Both calls take us right back into `claude-native-binding.node`. Following the key creation path leads us to a call to `SecKeyCreateRandomKey()` at `0x208bb0`. Just above it, Claude sets `kSecAttrTokenID` to `kSecAttrTokenIDSecureEnclave`, asking macOS to [generate the key in the Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave).

Claude signs a digest that incorporates, amongst other things, a challenge supplied by Anthropic and a hash of the JSON string that goes into `sync.r`. It includes both the signature (`g`) and the public key (`p`) in its response.

> **Analyst Notes (Under the Hood):**
>
> Native bindings invoke `SecKeyCreateRandomKey()` with `kSecAttrTokenIDSecureEnclave` to bind device trust to Apple's hardware Secure Enclave [https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave].

### Reporting Back to Anthropic

So, what actually leaves the Mac? Though we don’t have a captured report to poke through, we do have the code that builds it.

Back in `index.chunk-nracrcbm.js` we find two calls to a function named `f`. Each issues an HTTP `POST` to `/api/organizations/<organization>/device_check_token`. In response to the first, Anthropic’s server can specify which fields it’s interested in and supply a grant for the worker.

On launch, Claude can write a timestamp to a separate local store named `umber-finch` *before* making that first request. So, as Anthropic notes in its FAQ, even finding this file on disk doesn’t tell you whether the device check ran.

If the check proceeds, Claude makes the second call. Here’s an abbreviated version with a few variables renamed. The function `f` wraps the supplied data in an object named `sync`.

```javascript
let report = JSON.stringify({...facts, h: workerHash, b: keyHashes});

// ...

await f({
    a: 2,
    m: reason,
    c: challenge,
    r: report,
    ...workerResult,
    e: errors,
    k: signatures,
    // ...
});
```

Say my Mac has 16 GiB of RAM and Anthropic asked for `d7`. We’d find `"d7":16384` in the JSON string in `sync.r`. Claude can report this even without decrypting `umber-finch.bin`.

And that public key? If the `d39` request succeeds, it’s right there in `sync.k[0].p`, Base64-encoded. Depending on what the server requested, Claude can *also* include a SHA-256 hash of the public key in the `b` array inside the JSON string in `sync.r`.

Didn’t Anthropic say it hashed device identifiers locally? It did, with one rather interesting exception. For a public key generated by the app, Anthropic says it hashed the key *before storing it*. That squares with what we see in `d39`, though we can’t verify what happened server-side.

The worker can receive the keyboard and mouse counts, a random identifier, and an Apple DeviceCheck token. We can’t tell which of these, if any, end up in the worker’s output (`sync.n`).

One other value caught my eye. Claude passes the worker the result of calling `app.getPath("userData")`. On my Mac that path might look something like this.

```text
/Users/patrick/Library/Application Support/Claude
```

Spot the username? I can show you where Claude hands that path to the worker. Whether Anthropic ever saw it, I couldn’t tell you.

> **Analyst Notes (Under the Hood):**
>
> Device state telemetry and public keys are transmitted via POST requests to `/api/organizations/<organization>/device_check_token`, potentially leaking local user paths.

### Conclusions

So, would I classify Umber Finch as spyware in the traditional sense of the word? Based on what I could verify on macOS, I wouldn’t.

If I were trying to ferret out account farms and the same public key kept showing up in reports from, say, a hundred different Claude accounts, I’d certainly take a closer look. So yes, Anthropic’s explanation strikes me as quite plausible.

Still, we identified 37 fields in the JavaScript alone, without ever decrypting `umber-finch.bin`. That’s quite a bit of information Claude *could* collect about my Mac.

[Anthropic says](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) it’s deleting the data it collected, except where it’s legally required to retain it. What I’d still love to know is which of those fields, if any, they actually requested from *my* Mac.

And as for how much these companies know about *me* …well, I probably ought to go back and read through my chats. 😅

> **Analyst Notes (Under the Hood):**
>
> While extensive telemetry fields were discovered, the component functions as an anti-fraud mechanism rather than traditional spyware [https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude].

---

## Case Card

### Embedded Encrypted Payload

The application shipped with an encrypted payload file containing multiple length-prefixed records. These records were processed using an encryption key obtained from a server-issued grant.

**The assumption that failed:** Defenders assumed that bundling encrypted components inside client applications would prevent external analysis and decryption.

**Primitive:** A secret that proves identity can be read by others (seed). Keys, tokens or cookies end up where the wrong party can copy them.

**Ask of any system:** Where does this secret rest, travel or get logged?

**Moves:** Read the code the product ships; Take the sample apart

**How they found it:**

1. Check the app.asar archive using grep for the payload name. ([source](https://objective-see.org/blog/blog_0x8B.html): "% LC_ALL=C grep -aoF 'umber-finch.bin' "$OLD/Resources/app.asar"")
2. Extract the encrypted payload from the archive. ([source](https://objective-see.org/blog/blog_0x8B.html): "% npx @electron/asar extract-file "$ASAR" resources/umber-finch.bin")
3. Inspect the first bytes of the payload and identify length-prefixed records. ([source](https://objective-see.org/blog/blog_0x8B.html): "% xxd -l 32 umber-finch.bin")

### Extensive Device Enumeration

The application collected numerous hardware, system, and environment parameters from the device when requested by the server. This information included operating system versions, CPU specifications, display details, and runtime flags.

**The assumption that failed:** Developers assumed that collecting broad hardware and environment telemetry would remain undetected by end users.

**Primitive:** Excessive Environment Profiling (proposed). Software aggregates detailed hardware and system metrics beyond what is strictly necessary for basic functionality.

**Ask of any system:** What system and hardware metrics does the application harvest during execution?

**Moves:** Read the code the product ships

**How they found it:**

1. Search the JavaScript files to find the object containing various device check functions. ([source](https://objective-see.org/blog/blog_0x8B.html): "Within index.chunk-nracrcbm.js we find an object named D containing a rather extensive collection of functions.")
2. Examine the native library imports using nm to trace function calls. ([source](https://objective-see.org/blog/blog_0x8B.html): "% nm -arch arm64 -u "$NATIVE" | grep CGSessionCopyCurrentDictionary")

### Native API Integration

The application executed native bindings to query system parameters, search registries, and interact with operating system session states. It also utilized hardware-backed key routines to generate cryptographic proofs.

**The assumption that failed:** Builders assumed that moving checks into native modules would adequately conceal the underlying data collection methods.

**Primitive:** Privileged Native Execution (proposed). Managed applications invoke native extension modules to access low-level operating system interfaces and hardware features.

**Ask of any system:** Does the application bridge into native code to access restricted system properties?

**Moves:** Read the code the product ships

**How they found it:**

1. Trace the key creation path in the native binding to identify Secure Enclave key generation. ([source](https://objective-see.org/blog/blog_0x8B.html): "Following the key creation path leads us to a call to SecKeyCreateRandomKey() at 0x208bb0.")

### Read next

- [technical analysis of Umber Finch](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/device-check-umber-finch-conclusions.md): It provides additional Windows-specific technical analysis, runtime tracing results, and structural details about the encrypted payload and query mechanisms.

---

## Research Dossier & Master Thread

### [Verified] Discovery Playbook
To check an Electron application for embedded device fingerprinting components or hidden payloads, analysts can execute the following triage steps and static checks [0]:

- Inspect the application bundle plist version info to identify specific application builds [0]:
  `plutil -extract CFBundleShortVersionString raw "/Applications/Claude.app/Contents/Info.plist"`
- Search the packed `app.asar` archive for target artifact names or strings using grep [0]:
  `LC_ALL=C grep -aoF 'umber-finch.bin' "/Applications/Claude.app/Contents/Resources/app.asar"`
- Extract specific embedded binaries and JavaScript components from the Electron archive using the asar utility [0]:
  `npx @electron/asar extract-file "$ASAR" resources/umber-finch.bin`
  `npx @electron/asar extract-file "$ASAR" .vite/build/index.chunk-nracrcbm.js`

### [Verified] Cross-Domain Transfer
- AI Agents and Assistants: Desktop applications built on frameworks like Electron routinely bundle native helper bindings, WebAssembly modules, and remote update mechanisms that can execute unprivileged client-side telemetry or device fingerprinting routines [0].
- macOS Native Addons: Modern macOS helper components (such as `.node` native modules and Swift addons) can interface with native operating system attestation features, including Apple DeviceCheck tokens and hardware-backed cryptographic keys [0].

### [Verified] Limits & Counter-Evidence
- The device fingerprinting component analyzed in Claude Desktop (`19.39161.1`) was part of a limited anti-fraud test running from December 15 to 27, 2026, reaching fewer than 10% of Free, Pro, Max, and Ultra accounts while excluding Team and Enterprise accounts, and has since been completely removed in stable release `20.3155.2` [0].
