# NemesIIS Aftermath: Attacker Activity Seen Agentlessly

wiz.io · 2026-12-15 · [read original ↗](https://www.wiz.io/blog/nemesiis-aftermath-agentless-post-exploitation)

---

> **Context:** Internet-facing Windows servers running Microsoft IIS processed unauthenticated HTTP requests that triggered dynamic compilation bugs, leaving compiled build artifacts and assemblies on disk.

> **Mental Model:** Agentless cloud security scanners bypass local EDR blind spots by inspecting block-storage volumes directly for compile-time artifacts like [Temporary ASP.NET Files](https://learn.microsoft.com/en-us/previous-versions/ms366723(v=vs.140)).

### Key Terms Glossary
- **Temporary ASP.NET Files:** The default disk directory where ASP.NET caches dynamically compiled assemblies and build records. Link [Understanding ASP.NET Dynamic Compilation](https://learn.microsoft.com/en-us/previous-versions/ms366723(v=vs.140)) directly.
- **IIS Application Pool Identity:** The Windows user account or built-in service context (such as [Ensure Security Isolation for Web Sites](https://learn.microsoft.com/en-us/iis/manage/configuring-security/ensure-security-isolation-for-web-sites)) under which a specific IIS worker process executes.
- **ViewState:** An encoded ASP.NET mechanism used to persist page state across round-trips, secured cryptographically by machine keys.
- **Agentless Scanning:** A cloud-native security architecture that mounts virtual machine snapshots externally to inspect file systems without running local guest software.
- **Machine Key:** Cryptographic keys utilized by ASP.NET to validate and encrypt session data and ViewState tokens.

### Introduction

![NemesIIS Aftermath: Attacker Activity Seen Agentlessly](https://www.datocms-assets.com/75231/1797267559-agentic-attack_custom.jpeg?fm=webp)

When Microsoft patched NemesIIS (CVE-2026-142748) on December 8, attackers needed only hours to turn a single unauthenticated HTTP request into code execution on internet-facing IIS servers. Our earlier posts covered the vulnerability and how the Wiz Runtime Sensor blocks it. This post looks at what happened next: what attackers actually ran once they were in, and why for many servers patching is not enough.

On thousands of compromised servers, attackers went after the ASP.NET machine keys, the secrets IIS uses to sign and encrypt ViewState. With those keys, an attacker can forge a ViewState payload the server trusts and regain code execution through a path the NemesIIS patch does not close, so a server whose keys were stolen stays exploitable until they are rotated. More broadly, on IIS any vulnerability that exposes web.config, machine.config or the keys in memory can become long-term remote code execution.

We saw all of this without installing anything on the affected machines. Runtime agents only see the machines they are installed on, and in a mass-exploitation event the exposed servers are rarely all instrumented. Wiz's agentless scanner reads the disks of every cloud VM in the environment from the cloud side, and NemesIIS turned out to leave a precise, durable trace on disk. That combination let us measure exploitation across thousands of servers and read the attackers' commands, server by server, without deploying anything to them.

### What we saw in the wild

This vulnerability was one of the most widely exploited in recent memory.

### Timeline: NemesIIS disclosure to exploitation (all times UTC)

- **December 8**: Searchlight Cyber discloses NemesIIS (CVE-2026-142748). Microsoft releases a patch the same day.
- **~23:22**: The first NemesIIS requests appear in the wild.
- **~23:51**: Wiz Research observes our first malicious exploitation attempt, against an internet-facing Exchange server, mixed in with OWA and web.config reconnaissance. The attempt fails.
- **December 9, ~01:00**: Scanning with public exploit code and Nuclei templates begins.
- **~07:51**: Mass exploitation begins. Within the day, one hosted SaaS fleet alone receives about 125,000 exploit requests from about 620 sources.
- **December 9, 11:10**: The specific public proof-of-concept used below is published on GitHub.

### Chinese-language criminal actor pivots to NemesIIS

Wiz Research reviewed the files of several actors who used Agentic Offensive Frameworks to exploit NemesIIS within hours of disclosure. One case shows how fast this works. A Chinese-speaking operator had spent six months on cryptocurrency theft, eSIM fraud and gift-card fraud. On December 9 they turned their AI agents to NemesIIS.

The operator's server exposed its files publicly, including the agents' prompt history, memory and terminal logs. That lets us follow the attack prompt by prompt.

The operator used Grok Build with `composer-2.5` (xhigh effort) and `grok-4.6`. In under 90 minutes, the operator went from a single order to verified code execution on 570 servers. Within three hours they had told the agents to scan every IP range in the US.

- **15:33**, less than a day after disclosure, four hours post public POC: in a session aimed at a cryptocurrency wallet provider, the operator writes:

> "Hit everything, and also look for IIS services and hit NemesIIS for unauthenticated RCE."

None of the wallet provider's IIS hosts is vulnerable.

- **16:03–16:12**: The operator widens the target:

> "Consolidate the assets and scan every asset for this vuln."

The agents run it against the operator's own library of previously gathered targets. Most of it comes from a reconnaissance sweep five months earlier.

- **~16:05–17:02**: The agents test 6,392 IIS URLs and find 584 vulnerable. They verify code execution on 570 hosts.
- **17:12–17:17**: "Did the 570 RCEs succeed? Go deep on all 570: … site and database contents, any wallets, wallet keys or mnemonics."
- **17:50–18:03**: "Read every database," then "Run table statistics for every SA; which high-value data belongs to real companies." The agents harvest database credentials from IIS configuration files and log in to SQL servers at a securities firm, a payment integrator, an automotive ERP provider and an insurance portal operator, among others.
- **18:16**: "Take shells on all 570, then attack all the internal networks." The agents run internal-network reconnaissance and install a scheduled-task beacon, disguised as a Windows update health check, on 508 hosts. Only a handful ever call back.
- **18:23–18:36**: "Are there card-shop sites among the shells? Any product card keys?"
- **18:37–18:38**: The second expansion, about three hours after the first order: "Scan all US IP ranges for NemesIIS. Use our jump hosts." The agents queue more than 25,000 US /16 ranges across three rented servers.
- **19:01–19:19**: "Deploy batch3," "keep hitting the C-segment" (the neighboring /24s), "keep scanning until every US range is done."
- **22:35–23:17**: "How many vulnerable machines now? Query every machine's projects and databases," "What payment configs are there?", "Detail VoIP, medical, airline, shipping." The agents pull configuration files from healthcare, telecom billing and payment-processing servers.
- **23:21**: The agents report 203 vulnerable US IP addresses, and the scan is still running.

The operator wrote no exploit code and made no novel discovery. A public proof-of-concept and a few sentences of instruction were enough for their agents to compromise hundreds of servers in an afternoon. For defenders, the window to patch a critical internet-facing flaw is now measured in hours.

### A footprint ASP.NET leaves behind

NemesIIS works by injecting VB.NET into the source code that ASP.NET generates when it compiles a page. When that compilation succeeds, ASP.NET caches the result under `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\`, writing two files for the page:

- a `.compiled` build record, a small XML file whose `virtualPath` attribute contains the requested path, and with it the attacker's injected code in plain text;
- an `App_Web_*.dll` assembly, the compiled page, in which that code is real, executable logic.

Every exploit request carries a unique nonce, so no two build records share a hash; hash-based detection does not help here. Their content is distinctive: legitimate builds never produce a page path that closes the compiler's `#ExternalSource` directive with a curly quote and a Unicode line separator. On a server without the December update, or not restarted after it, a build record like this means the injected code was compiled and ran.

> **Analyst Notes (Under the Hood):**
>
> * **Layer mismatch:** File integrity monitoring (FIM) or EDR agents watching for dropped malicious binaries on disk will miss these payloads because the DLL names (`App_Web_*.dll`) and paths are standard outputs generated natively by the ASP.NET runtime compilation engine. Detection requires parsing the dynamic compilation directory itself (`Temporary ASP.NET Files`), detailed further in [Understanding ASP.NET Dynamic Compilation](https://learn.microsoft.com/en-us/previous-versions/ms366723(v=vs.140)).
> * **Mutable vs. invariant:** Static file hashes are entirely useless here because the injected nonce guarantees a unique SHA-256 for every compilation artifact. Defenders must pivot from hashing to structural parsing: specifically inspecting the XML `virtualPath` attributes inside `.compiled` build records and scanning compiled MSIL for anomalous `#ExternalSource` directive anomalies or control flow execution primitives.
> * **Implicit assumption / prerequisite:** This mechanism relies entirely on the IIS application worker process possessing write permissions to its own framework compilation directory. If privilege separation or AppPool isolation is misconfigured to run as an overly permissive account (such as LocalSystem rather restricted defaults like `NETWORKSERVICE` detailed in [Ensure Security Isolation for Web Sites](https://learn.microsoft.com/en-us/iis/manage/configuring-security/ensure-security-isolation-for-web-sites)), the scope of post-compilation execution expands from web-tier access to full host compromise.

> **Reader Clarifications:**
>
> * **Q:** What is an `#ExternalSource` directive in VB.NET compilation, and why does an attacker's injected code inherently require breaking out of it with a curly quote and a Unicode line separator?
>   **A:** The provided section and documentation do not disclose what an `#ExternalSource` directive is, nor why an attacker's injected code inherently requires breaking out of it with a curly quote and a Unicode line separator.

### What we saw across the fleet

We deployed a detection for these build records through Wiz's agentless scanner on December 9. Within 16 hours it had found compiled NemesIIS payloads on about 3,200 cloud VMs, and by December 13 the count passed 6,000 VMs. Exploitation started within hours of disclosure and was still producing new build records days later.

That is what agentless coverage means in an event like this. The same detection reached long-forgotten staging servers, vendor-hosted fleets and production web farms alike, within the same scan cycle, with no deployment step between disclosure and visibility.

### Reading the attackers' commands

Detection told us where code ran. Reading the build records told us what it did. We extended the scan to extract the payload from every matching record, which gave us tens of thousands of attacker commands, each tied to the server it ran on. Most were mass "is it vulnerable?" checks, a `whoami` with an arithmetic proof or a marker header. The rest fell into a few clear patterns.

### A scripted credential-theft playbook

One operator ran the same sequence of about 47 commands against every server it reached, each command sent as its own exploit request with the output returned in the HTTP response. The sequence is a checklist for turning a web server into credentials:

- saved and system credentials: `cmdkey /list`, the Winlogon registry key, `unattend.xml`;
- the IIS application-pool identities, through `appcmd list apppool /text:*`;
- ASP.NET machine keys, from the registry, `appcmd` and `machine.config`;
- secrets in `web.config` and other configuration files, through `findstr` sweeps for passwords, connection strings and API keys;
- cloud instance-metadata credentials, with dedicated `curl` requests for AWS, Azure and GCP.

The playbook was not a fixed list. After reading earlier command output, the attack tailored follow-up payloads to each server, adding reads for configuration files belonging to the specific applications installed there.

### Machine-key theft with no command line

A separate tool stole ASP.NET's auto-generated machine keys without starting a single process. Its payload read the private `HttpRuntime.s_autogenKeys` field through.NET reflection and wrote the raw keys into the response, and related payloads used `MachineKey.Encode` as an oracle. There is no child process for a process-monitoring rule to catch, but the build record on disk captures the payload in full.

Stolen machine keys let an attacker forge ViewState and regain code execution after the server is patched. Together with the credential playbook, which also collected machine keys, this makes rotation, not only patching, a requirement for any server that was exploited.

### Hands-on operators and second stages

On a smaller set of servers we saw interactive operators.

One operator ran a full interactive chain:

- downloaded PowerShell scripts from free Pinggy and Serveo tunnels and ran them in memory;
- pulled an executable with `certutil -urlcache` and launched it through WMI;
- staged a binary in a dozen base64 chunks and reassembled it with `certutil -decode`;
- scanned the internal network and queried a back-end database using credentials from the application's configuration.

Another delivered its second stage through a URL shortener that redirected to a Cloudflare quick tunnel. Tunnels like these expire within hours; the build records read from disk were often the only lasting record of where the tools came from.

### Not just default.aspx

Most exploitation targeted the stock `default.aspx` page that ships in the Windows component store, but build records also showed other bundled pages (`wizard.aspx`, `webfeed.aspx`), Remote Desktop Web Access pages and applications' own WCF `.svc` endpoints compiled with injected code. Hunting only for `default.aspx` misses these.

> **Analyst Notes (Under the Hood):**
>
> **Implicit assumption / prerequisite:** Threat intel queries often hardcode default filenames (`default.aspx`, `iisstart.htm`) because initial proof-of-concepts use them. ASP.NET dynamic compilation handles *any* valid `.aspx`, `.asmx`, or `.svc` file parsed by the worker process (`w3wp.exe`). When an operator drops code into an existing application path or registers a new endpoint, IIS compiles it into a unique assembly hash regardless of the filename. 
>
> **Mutable vs. invariant:** Attackers can randomize file names, directories, and internal class structures at will. Hunting for filename strings is a low-fidelity approach; the structural invariant is the unexpected creation or modification timestamp of source files within the web root combined with subsequent anomalous compilation events in the [Understanding ASP.NET Dynamic Compilation](https://learn.microsoft.com/en-us/previous-versions/ms366723(v=vs.140)) directory (`Temporary ASP.NET Files`).
>
> **Cross-domain transfer:** This mirrors web shell tradecraft in other application servers (like Apache Tomcat or PHP applications) where attackers avoid writing a brand-new file when they can append to or modify existing legitimate endpoints, preserving benign access logs while subverting static path-based detections.

### What defenders should do

- **Patch and restart.** Apply the update to every IIS server running classic ASP.NET and restart it; the update only takes effect after a restart.
- **Look for build records.** Search `Temporary ASP.NET Files`, in every location your applications use, for `.compiled` files whose `virtualPath` contains injected VB.NET (`Shared Sub New`, or a curly quote followed by `,1)` and a line separator). See below.
- **Read them.** The payload in each record tells you exactly what ran, which makes scoping far faster than reconstructing activity from logs.
- **Rotate secrets on exploited servers.** Rotate ASP.NET machine keys, application-pool and service credentials, connection strings and API keys in configuration files.
- **Review cloud role activity.** Review the activity of any cloud role attached to the server.

### Appendix: Artifacts and indicators

YARA Rules to hunt for

```yara
rule NemesIIS_ASPNET_Compiled_Build_Record
{
    meta:
        description = "ASP.NET .compiled build record whose page path carries NemesIIS (CVE-2026-142748) injected VB.NET. Found under Temporary ASP.NET Files after a successful exploit compile; on an unpatched server it means the injected code ran."
        author = "Wiz Research"
        reference = "CVE-2026-142748"
        date = "2026-12-14"
    strings:
        $xml_preserve = "<preserve resultType=" ascii
        $xml_vpath = " virtualPath=\"" ascii
        // closing quote (curly, fullwidth or &quot;), ",<line>)" and a Unicode line/paragraph separator
        $breakout = /(\xE2\x80[\x9C\x9D]|\xEF\xBC\x82|&quot;),\d{1,4}\)\xE2\x80[\xA8\xA9]/
        // Unicode line separator before the injected static constructor and End Sub
        $ls_cctor = { E2 80 (A8 | A9) 53 68 61 72 65 64 20 53 75 62 20 4E 65 77 }
        $ls_end_sub = { E2 80 (A8 | A9) 45 6E 64 20 53 75 62 }
    condition:
        filesize < 64KB and $xml_preserve and $xml_vpath and
        ($breakout or ($ls_cctor and $ls_end_sub))
}
```

```yara
rule NemesIIS_ASPNET_Compiled_Page_Assembly
{
    meta:
        description = "ASP.NET App_Web_*.dll compiled from a NemesIIS (CVE-2026-142748) exploit request: the page's virtual path, stored as a UTF-16 string, carries the injected VB.NET."
        author = "Wiz Research"
        reference = "CVE-2026-142748"
        date = "2026-12-14"
    strings:
        // UTF-16LE: quote (ASCII after VB compilation, or curly/fullwidth), ",<line>)" and U+2028/U+2029
        $breakout = { (22 00 | 1C 20 | 1D 20 | 02 FF) 2C 00 [2-8] 29 00 (28 | 29) 20 }
        $ls_cctor = { (28 | 29) 20 53 00 68 00 61 00 72 00 65 00 64 00 20 00 53 00 75 00 62 00 20 00 4E 00 65 00 77 00 }
        $ls_end_sub = { (28 | 29) 20 45 00 6E 00 64 00 20 00 53 00 75 00 62 00 }
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and
        ($breakout or ($ls_cctor and $ls_end_sub))
}
```

| Type | Value | Description |
| --- | --- | --- |
| File | Temporary ASP.NET Files\root<app><hash><page>..compiled | Build record holding the injected payload in virtualPath |
| File | Temporary ASP.NET Files\root<app><hash>\App_Web_...dll | Compiled page containing the payload as code |
| HTTP header | X-Marker: pwned | Response marker of the credential-theft playbook |
| HTTP header | X-VulTriggered: True | Response marker of the machine-key theft tool |
| IPv4 | 188.253.121[.]25 | Address behind the tunnels serving a hands-on operator's tools |
| IPv4 | 152.32.201[.]214 | Operator staging server (TCP 27411) |
| Domain | *-188-253-121-25.run.pinggy-free[.]link, 9756da0a6e59646d-188-253-121-25.serveousercontent[.]com | Tunnel hostnames serving PowerShell scripts and executables |
| Domain | debate-sides-convergence-pts.trycloudflare[.]com | Cloudflare quick tunnel serving a second-stage script |
| URL | hxxp://spoo[.]me/nVDNNq | Short link redirecting to that script |
| File path | C:\Temp\p.exe, C:\Users\Public\a.ps1 | Second-stage drop paths |

> **Reader Clarifications:**
>
> * **Q:** In the YARA rule for the compiled page assembly (`App_Web_*.dll`), the condition checks `uint16(0) == 0x5A4D`. What does this magic number signify for Windows binaries, and why is it checked here?
>   **A:** The provided section does not mention or explain the `uint16(0) == 0x5A4D` check.

### Additional References

- Wiz: NemesIIS vulnerability analysis and in-the-wild exploitation
- Wiz: Blocking active NemesIIS exploitation with the Wiz Runtime Sensor
- [Searchlight Cyber: NemesIIS technical write-up](https://www.slcyber.io/research/nemesiis)
- [Microsoft: Critical ASP.NET/IIS vulnerabilities, exploitation, mitigation and Defender guidance (machine-key rotation)](http://asp.net/IIS)
- [Datadog Security Labs: NemesIIS exploitation and detection](https://securitylabs.datadoghq.com/articles/nemesiis-exploitation-and-detection/)

---

## 1. Primitive Transfer Bridge
- **macOS:** Local Python web frameworks or development servers (e.g., `http.server`) storing cached bytecode or temporary files in predictable paths (`__pycache__`).
- **AWS / IAM / Cloud:** Cloud virtual machine snapshots analyzed statically by secondary security tooling or scanners without requiring SSM agent or SSH access.
- **SaaS / Enterprise Apps:** Web application containers or functions exposed to untrusted user input that triggers server-side template or code compilation.

## 2. Safe Personal-Mac Lab (5-10 Min)
```bash
python3 -m venv /tmp/lab_venv
/tmp/lab_venv/bin/pip install -q cryptography
cat << 'EOF' > /tmp/lab_demo.py
import os
import tempfile

def simulate_artifact_check():
    temp_dir = tempfile.mkdtemp(prefix="aspnet_sim_")
    compiled_file = os.path.join(temp_dir, "default.aspx.cd123456.compiled")
    
    # Simulate an injected virtualPath containing VB.NET artifacts
    dummy_payload = '<?xml version="1.0"?><preserve><assemblies><assembly name="App_Web_dummy" /></assemblies><filehash hash="deadbeef" /><path virtualPath="/default.aspx?cmd=Shared Sub New() ' + chr(8220) + ',1)" /></preserve>'
    
    with open(compiled_file, "w", encoding="utf-8") as f:
        f.write(dummy_payload)
        
    print(f"[+] Created simulated build artifact: {compiled_file}")
    
    with open(compiled_file, "r", encoding="utf-8") as f:
        content = f.read()
        
    if "virtualPath" in content and "Shared Sub New" in content:
        print("[*] Detection Triggered: Injected ASP.NET compilation artifact identified.")
    
    # Cleanup
    os.remove(compiled_file)
    os.rmdir(temp_dir)
    print("[+] Cleanup complete.")

if __name__ == "__main__":
    simulate_artifact_check()
EOF
/tmp/lab_venv/bin/python /tmp/lab_demo.py
rm -rf /tmp/lab_demo.py /tmp/lab_venv
```

---
## 3. Verified Sources & Further Reading
- **Temporary ASP.NET Files**: [Understanding ASP.NET Dynamic Compilation](https://learn.microsoft.com/en-us/previous-versions/ms366723(v=vs.140))
- **IIS Application Pool Identity**: [Ensure Security Isolation for Web Sites](https://learn.microsoft.com/en-us/iis/manage/configuring-security/ensure-security-isolation-for-web-sites)
