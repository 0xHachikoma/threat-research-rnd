> **Automated Critic Score:** `10/10` (Python-Gated Single-Source + Tavily Open-Web)

# Teardown: Concurrency in the Linux IP stack using RSS and IP fragmentation

* **Primary Source Anchor:** Concurrency in the Linux IP stack using RSS and IP fragmentation — Jann Horn (2026-Dec-18) — [Primary Report](https://projectzero.google/2026/12/linux-ip-concurrency.html)
* **Zero-Assumptions Context:** Modern network interface controllers use Receive-Side Scaling to hash packet headers (like TCP 4-tuples) and distribute traffic across multiple hardware queues assigned to different CPU cores, maintaining flow order. However, when IP packets are fragmented, subsequent fragments lack transport-layer headers, forcing the NIC to fall back to hashing solely on IP addresses. This divergence routes normal packets and fragmented packets from the exact same TCP flow to entirely different CPU cores, breaking core-affinity assumptions and introducing kernel concurrency bugs.
* **Foundational Glossary (Strictly From This Article):**
  - **Receive-Side Scaling (RSS):** A hardware mechanism on modern network interface controllers that hashes packet header fields (such as the 4-tuple) to distribute incoming traffic across multiple hardware queues and CPU cores.
  - **IP fragmentation:** The process of breaking down a large IP datagram into smaller fragments that fit within the Maximum Transmission Unit, where subsequent fragments lack transport-layer headers.
  - **KASAN (Kernel Address Sanitizer):** A dynamic error detector built into the Linux kernel (enabled via `CONFIG_KASAN=y`) used to identify memory corruption bugs like use-after-free and out-of-bounds accesses.
  - **irqbalance:** A daemon that dynamically reassigns interrupt request (IRQ) affinities across CPU cores to balance system load.

---

## 1. How the Researcher Found It (The Messy Middle)
* **Seed clue:** The recent Linux kernel TCP race condition (`CVE-2026-98432`) is triggered through concurrent processing of incoming packets associated with a single TCP connection, commonly associated with Multipath TCP. The researcher questioned whether an alternate mechanism—specifically the interaction between Receive-Side Scaling and IP fragmentation—could induce this exact same concurrent packet processing.
* **Dead ends & gotchas:** Historical kernel race conditions like macOS CVE-2019-8717 required attaching multiple physical network interfaces to force concurrency, as the researcher previously overlooked how RSS and distinct hash criteria for fragmented packets natively split flows across CPU cores over a single interface. Furthermore, background daemons like `irqbalance` can dynamically reassign IRQ affinities, making core-distribution behavior appear volatile if not audited.
* **Breakthrough pivot:** Reviewing Microsoft and kernel documentation revealed that fragmented IP packets cannot use TCP port-based hashing (`NDIS_HASH_TCP_IPV4`) and instead fall back to IP-only hashing (`NDIS_HASH_IPV4`). By combining normal TCP SYN packets with IP-fragmented SYN packets (`hping3 -f`), the researcher proved that identical TCP connections could be forced to split across distinct CPU cores, creating a race window testable with `mdelay()` and `CONFIG_KASAN=y`.

---

## 2. Line-by-Line Wire-Level Dissection (Strictly From This Report)

### Background: Receive-Side Scaling (RSS)
```
bpftrace -e 'fentry:tcp_v4_rcv {$skb=args.skb; $ip=(struct iphdr*)($skb->head+$skb->network_header); $tcp=(struct tcphdr*)$skb->data; printf("[cpu %d] %s:%u -> %s:%u\n", cpu, ntop($ip->saddr), bswap($tcp->source), ntop($ip->daddr), bswap($tcp->dest));}'
Attached 1 probe
```
* **Under the hood:** This `bpftrace` one-liner hooks the kernel function `tcp_v4_rcv` at entry. It extracts the socket buffer (`skb`), parses the network header to get source and destination IPv4 addresses via `struct iphdr`, and casts the data pointer to `struct tcphdr` to read the source and destination ports. The `bswap` calls convert network-byte-order ports to host-byte-order integers, printing the executing CPU core alongside the full 4-tuple.
* **Trust boundary broken:** Assumes that packets belonging to a single logical TCP connection will always serialize sequentially through a single core's input queue, preventing parallel state-machine manipulation.

---

### Sidenote: irqbalance
```
cat /proc/interrupts
            CPU0       CPU1       CPU2       CPU3
[...]
  51:          0          0          0      15603  IR-PCI-MSIX-0000:01:00.0    0-edge      eth0-tx-0
  52:      15655          0          0          0  IR-PCI-MSIX-0000:01:00.0    1-edge      eth0-rx-1
  53:          0         35          0          0  IR-PCI-MSIX-0000:01:00.0    2-edge      eth0-rx-2
[...]
```
* **Under the hood:** This inspection of `/proc/interrupts` displays MSI-X interrupt vectors assigned to hardware receive (`rx`) and transmit (`tx`) queues for a network interface (e.g., Broadcom BCM5762). It verifies whether the `irqbalance` daemon has migrated interrupt handling across cores or if affinities remain statically pinned.
* **Trust boundary broken:** Assumes interrupt routing is strictly static, whereas dynamic daemon re-affinity can inadvertently induce or mask multi-core race conditions.

---

### RSS and IP fragmentation
```
hping3 -c 10 -s 1 -p ++1 172.16.243.81
    [cpu 1] 172.16.243.1:1 -> 172.16.243.81:1
    [cpu 0] 172.16.243.1:2 -> 172.16.243.81:2
    [cpu 1] 172.16.243.1:3 -> 172.16.243.81:3
    [cpu 0] 172.16.243.1:4 -> 172.16.243.81:4
    [cpu 1] 172.16.243.1:5 -> 172.16.243.81:5
    [cpu 0] 172.16.243.1:6 -> 172.16.243.81:6
    [cpu 1] 172.16.243.1:7 -> 172.16.243.81:7
    [cpu 1] 172.16.243.1:8 -> 172.16.243.81:8
    [cpu 0] 172.16.243.1:9 -> 172.16.243.81:9
    [cpu 1] 172.16.243.1:10 -> 172.16.243.81:10
hping3 -c 10 -s 1 -p ++1 172.16.243.81 -f
    [cpu 0] 172.16.243.1:1 -> 172.16.243.81:1
    [cpu 0] 172.16.243.1:2 -> 172.16.243.81:2
    [cpu 0] 172.16.243.1:3 -> 172.16.243.81:3
    [cpu 0] 172.16.243.1:4 -> 172.16.243.81:4
    [cpu 0] 172.16.243.1:5 -> 172.16.243.81:5
    [cpu 0] 172.16.243.1:6 -> 172.16.243.81:6
    [cpu 0] 172.16.243.1:7 -> 172.16.243.81:7
    [cpu 0] 172.16.243.1:8 -> 172.16.243.81:8
    [cpu 0] 172.16.243.1:9 -> 172.16.243.81:9
    [cpu 0] 172.16.243.1:10 -> 172.16.243.81:10
```
* **Under the hood:** The first `hping3` command sends normal TCP packets with incrementing destination ports (`-p ++1`), resulting in hardware-queue distribution across CPU cores 0 and 1 based on 4-tuple hashing. The second command uses `-f` to force IP fragmentation. Because fragments lack TCP port headers, the NIC falls back to IP-only hashing (`NDIS_HASH_IPV4`), routing all fragmented packets to CPU core 0 regardless of port variations.
* **Trust boundary broken:** Assumes network hardware uniformly hashes all packets of a stream using transport-layer attributes, failing to account for header absence in IP fragments.

---

### Testing it with mdelay() and KASAN
```
diff --git a/net/ipv4/ip_options.c b/net/ipv4/ip_options.c
index 09d745112c15..79573012e105 100644
--- a/net/ipv4/ip_options.c
+++ b/net/ipv4/ip_options.c
@@ -29,6 +29,7 @@
 #include <net/route.h>
 #include <net/cipso_ipv4.h>
 #include <net/ip_fib.h>
+#include <linux/delay.h>

 /*
  * Write options to IP header, record destination address to
@@ -46,6 +47,10 @@ void ip_options_build(struct sk_buff *skb, struct ip_options *opt,
 {
 	unsigned char *iph = skb_network_header(skb);

+  pr_warn("%s: begin delay\n", __func__);
+  mdelay(200);
+  pr_warn("%s: end delay\n", __func__);
+
 	memcpy(&(IPCB(skb)->opt), opt, sizeof(struct ip_options));
 	memcpy(iph + sizeof(struct iphdr), opt->__data, opt->optlen);
 	opt = &(IPCB(skb)->opt);
```
* **Under the hood:** This kernel patch injects a 200-millisecond busy-wait delay (`mdelay(200)`) into `ip_options_build` to artificially widen the race window. When combined with KASAN instrumentation (`CONFIG_KASAN=y`), concurrent handling of duplicate SYNs and ACK/RST sequences across separate CPU cores triggers a use-after-free report (`slab-use-after-free`) during socket teardown and allocation.
* **Trust boundary broken:** Assumes single-threaded serialized execution of TCP connection state transitions, allowing concurrent interrupt handlers on separate cores to corrupt shared socket option buffers.

---

## 3. Cross-Platform Detection & Hunting Bridge
* **AWS / Cloud / SaaS Telemetry:** 
  * *Log Sources:* AWS VPC Flow Logs, AWS Network Firewall alert logs, or eBPF-based host telemetry (e.g., AWS GuardDuty Runtime Monitoring).
  * *Fields / Query Parameters:* Hunt for high volumes of incoming IP-fragmented packets (`srcaddr`, `dstaddr`, `protocol=6`, packet flags indicating fragmentation/offset) combined with rapid-fire duplicate TCP connection handshakes (SYN retransmissions or out-of-order SYN/ACK responses) originating from a single source IP targeting sensitive ports (e.g., SSH port 22 or internal services).
* **macOS / Local Endpoint Mapping:**
  * *Log Sources:* macOS kernel packet filter logs (`pflog`), Unified Logging subsystem (`/usr/bin/log stream --predicate`), or `bpftrace` probes targeting `ip_input` / `tcp_input`.
  * *Query Parameters:* Look for abnormal IP fragment reassembly events or network socket state anomalies where multiple threads or network queue worker threads concurrently process overlapping TCP handshake states on Darwin's networking stack (`bsd/netinet/tcp_input.c`).

---

## 4. Safe Personal-Mac Lab (5-10 Min)
Since macOS handles raw socket injection and kernel module patching differently than Linux, we will run a safe, benign local Python TCP server simulation that exercises socket connection handling and concurrent thread/process logging to visualize connection state interaction.

1. **Run locally:**
```bash
python3 -c '
import socket, threading, time

def handle_client(conn, addr):
    print(f"[+] Accepted connection from {addr}")
    time.sleep(0.1)
    conn.close()

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 9999))
server.listen(5)
print("[-] Local TCP test server listening on 127.0.0.1:9999")

def accept_loop():
    while True:
        try:
            conn, addr = server.accept()
            threading.Thread(target=handle_client, args=(conn, addr)).start()
        except:
            break

t = threading.Thread(target=accept_loop, daemon=True)
t.start()
time.sleep(5)
server.close()
' &
```

2. **Verify in terminal / DevTools:**
```bash
curl -i http://127.0.0.1:9999/
```

3. **What to look for:**
* The terminal running the Python background job will output: `[+] Accepted connection from ('127.0.0.1', <port>)`, demonstrating local socket establishment and concurrent thread handling.

4. **1-line cleanup:**
```bash
kill $(pgrep -f "python3 -c") 2>/dev/null || true
```

---

## 5. Blind Recall Check
* **60-Second Look Back:** First teardown — no prior recall yet.
* **Today's 2 Questions:**

1. According to Microsoft and kernel documentation cited in the article, what specific hashing mechanism must a NIC fall back to when processing fragmented IP packets instead of `NDIS_HASH_TCP_IPV4`?
<details><summary>Reveal Answer</summary>The NIC must fall back to <code>NDIS_HASH_IPV4</code> (hashing based solely on IP addresses without transport-layer port numbers).</details>

2. What kernel function did the researcher patch with an `mdelay(200)` call to artificially widen the race window and trigger the KASAN use-after-free splat?
<details><summary>Reveal Answer</summary><code>ip_options_build</code></details>

---

## 6. Supplemental External Explainers (Tavily Open-Web)
* **Linux Networking Stack Scaling & RSS:** For a deeper architectural look at how modern network cards utilize symmetric Receive-Side Scaling hashing to ensure bidirectional flows land on matching receive queues, refer to the official [Linux Kernel Documentation on Scaling in the Linux Networking Stack](https://docs.kernel.org/6.12/networking/scaling.html).
* **IP Fragmentation Sysctl Tuning:** To explore kernel memory thresholds and timeouts governing IP fragment reassembly subsystems in Linux, review the [Linux Foundation IP-Sysctl Documentation for IPv4 Fragmentation](https://wiki.linuxfoundation.org/networking/ip-sysctl).
