# CVE-2024-38063 — Windows TCP/IP (`tcpip.sys`) IPv6 Vulnerability Analysis

This repository contains a static proof-of-concept (PoC) trigger script ([`cve-2024-38063.py`](./cve-2024-38063.py)) and technical documentation for **CVE-2024-38063**, a critical integer underflow vulnerability in the Microsoft Windows TCP/IP kernel driver (`tcpip.sys`) affecting IPv6 packet processing.

> [!CAUTION]
> **Educational & Defensive Research Only**  
> The files in this repository are provided strictly for vulnerability research, root-cause education, and authorized defensive validation in isolated test environments. Do not deploy or test against systems or networks without explicit authorization from the owner.

---

## Vulnerability Overview

| Attribute | Details |
| :--- | :--- |
| **CVE ID** | [CVE-2024-38063](https://nvd.nist.gov/vuln/detail/CVE-2024-38063) |
| **Weakness** | Integer Underflow / Wraparound (`CWE-191`) leading to Out-of-Bounds Write |
| **CVSS v3.1 Score** | **9.8 (Critical)** |
| **Affected Component** | Windows TCP/IP Stack (`tcpip.sys`) — IPv6 extension header & fragment handling |
| **Disclosure / Patch Date** | August 13, 2024 (Microsoft Patch Tuesday) |
| **PoC Scope** | Non-weaponized **Denial of Service / memory corruption trigger** (no RCE payload) |

### Summary

CVE-2024-38063 occurs in how `tcpip.sys` handles batched/coalesced IPv6 packets when an unrecognized IPv6 Destination Option triggers error handling alongside IPv6 fragment reassembly. On unpatched systems with IPv6 enabled, an unauthenticated remote sender can cause kernel memory corruption—typically resulting in a system crash (BSOD / bugcheck) or, with specialized heap manipulation beyond the scope of this PoC, arbitrary code execution with `SYSTEM` privileges.

---

## Technical Root Cause

At a high level, the vulnerability stems from state desynchronization across coalesced `NET_BUFFER_LIST` / `NET_BUFFER` packet chains in `tcpip.sys`:

1. **Packet Coalescing & Offset Tracking:** When multiple incoming IPv6 packets are batched together for receive processing, `tcpip.sys` chains them in a linked list and tracks parser progress using current-offset metadata inside each packet's `NET_BUFFER`.
2. **Error Handling Side Effect (`Ipv6pProcessOptions` → `IppSendErrorList`):** When an IPv6 packet includes an unrecognized Destination Option whose top two option-type bits specify error reporting (e.g., `0x81`), `Ipv6pProcessOptions` invokes `IppSendErrorList()` across the packet list rather than handling a single packet in isolation. Side effects in unicast error-list processing reset or misalign buffered packet offsets/fields across the chain.
3. **Integer Underflow During Fragment Processing (`Ipv6pReceiveFragment`):** Subsequent fragmented packets coalesced into the misaligned state interact with length/offset arithmetic without sufficient bounds validation, causing an integer underflow (`CWE-191`) and miscalculating reassembly object sizes/offsets.
4. **Reassembly Timeout Cleanup (`Ipv6pReassemblyTimeout`):** After Windows' 60-second IPv6 fragment reassembly timeout expires, `Ipv6pReassemblyTimeout()` processes the stale, corrupted reassembly entries, triggering an out-of-bounds kernel memory write and bugcheck.

---

## Code Analysis (`cve-2024-38063.py`)

`cve-2024-38063.py` is a 40-line Python script built on **Scapy** (`scapy.all`). It generates and transmits batches of malformed/fragmented IPv6 packet triplets and then waits 60 seconds for the kernel reassembly timeout.

### 1. Configuration Variables (Lines 4–8)

| Variable | Value in Script | Purpose |
| :--- | :--- | :--- |
| `iface` | `'wlan0'` | Network interface passed to Scapy's `send()` / `sendp()`. |
| `ip_addr` | `'fe80::601b:199c:beb5:a666'` | Target IPv6 address (currently a link-local address). |
| `mac_addr` | `''` | Optional Layer-2 destination MAC address. When empty, Scapy routes at Layer 3 (`send()`); when populated, frames are wrapped with `Ether(dst=mac_addr)` and sent at Layer 2 (`sendp()`). |
| `num_tries` | `20` | Number of distinct `(hlim, frag_id)` packet groups generated per batch (`i = 0..19`). |
| `num_batches` | `20` | Number of times the inner `num_tries` sequence is repeated. |

### 2. Packet Triplet Construction (`get_packets` / `get_packets_with_mac`, Lines 10–24)

For each index `i`, the script sets `frag_id = 0xdebac1e + i` and constructs three IPv6 packets sharing `fl=1` (Flow Label) and `hlim=64+i` (Hop Limit):

1. **Packet 1 — Triggering Destination Option Error:**
   ```python
   IPv6(fl=1, hlim=64+i, dst=ip_addr) / IPv6ExtHdrDestOpt(options=[PadN(otype=0x81, optdata='a'*3)])
   ```
   - Uses `PadN` as a container to emit raw option type `0x81` (`0b10000001`) with 3 bytes of data (`'aaa'`), padded by Scapy to an 8-byte Destination Options header.
   - Under RFC 8200, the high-order bits `10` in option type `0x81` instruct the receiver to discard the packet and generate an ICMPv6 Parameter Problem message—pushing the packet into `Ipv6pProcessOptions` / `IppSendErrorList`.

2. **Packet 2 — Initial IPv6 Fragment:**
   ```python
   IPv6(fl=1, hlim=64+i, dst=ip_addr) / IPv6ExtHdrFragment(id=frag_id, m=1, offset=0) / 'aaaaaaaa'
   ```
   - Sets More Fragments (`m=1`), `offset=0`, and an 8-byte payload (`'aaaaaaaa'`).

3. **Packet 3 — Trailing Empty IPv6 Fragment:**
   ```python
   IPv6(fl=1, hlim=64+i, dst=ip_addr) / IPv6ExtHdrFragment(id=frag_id, m=0, offset=1)
   ```
   - Sets `m=0` (last fragment) and `offset=1` (8-octet unit offset, i.e., byte offset 8) with no payload, creating an edge-case fragment entry held in the target's reassembly table.

### 3. Batching & Transmission (Lines 26–35)

```python
for _ in range(num_batches):
    for i in range(num_tries):
        final_ps += get_packets(i) + get_packets(i)
```

- Each `(batch, i)` iteration appends `get_packets(i)` **twice** (6 packets per iteration) to increase the likelihood of packet coalescing and duplicate-state handling in `tcpip.sys`.
- Total packets queued in `final_ps`: `20 * 20 * 6 = 2,400` packets.
- Transmits all packets in one batch via `sendp(final_ps, iface=iface)` if `mac_addr != ''`, or `send(final_ps, iface=iface)` otherwise.

### 4. Reassembly Timeout Countdown (Lines 37–40)

- Sleeps for **60 seconds** (`for i in range(60): time.sleep(1)`), matching the Windows IPv6 fragment reassembly timeout window so `Ipv6pReassemblyTimeout()` executes cleanup on any corrupted entries.

---

## Affected Systems

Per the Microsoft Security Response Center (MSRC) advisory for CVE-2024-38063, systems with **IPv6 enabled** (default on most Windows installations) prior to the August 2024 updates are affected, including:

- **Windows 10:** Versions 1507, 1607, 1809, 21H2, 22H2
- **Windows 11:** Versions 21H2, 22H2, 23H2, 24H2
- **Windows Server:** 2008 SP2, 2008 R2 SP1, 2012, 2012 R2, 2016, 2019, 2022, and 23H2 (including Server Core)

---

## Mitigation & Defensive Guidance

1. **Apply Official Security Updates (Recommended):**  
   Install the **August 2024 Patch Tuesday** (or later) cumulative security updates from Microsoft to patch `tcpip.sys`.
2. **Temporary Workaround (If Patching Is Delayed):**  
   Disable IPv6 on network interfaces where it is not required. Note that Microsoft advises testing for service dependencies before disabling IPv6, as certain Windows components rely on it.
3. **Network & Host Monitoring:**  
   - Inspect/alert on bursts of malformed IPv6 packets containing unrecognized Destination Options (`otype=0x81`) paired with anomalous or zero-payload IPv6 fragments.
   - Monitor unpatched Windows hosts for unexpected `tcpip.sys` bugchecks or kernel crash dumps.

---

## Dependencies & Pre-Upload Note

- **Runtime dependency:** Python 3 with `scapy` installed.
- **Sanitization check before publishing:** `cve-2024-38063.py` currently contains hardcoded values (`iface = 'wlan0'` and `ip_addr = 'fe80::601b:199c:beb5:a666'`). Review whether you want to replace `ip_addr` with a placeholder before committing to a public repository.

---

## References

- [Microsoft Security Response Center (MSRC) — CVE-2024-38063](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38063)
- [NIST National Vulnerability Database (NVD) — CVE-2024-38063](https://nvd.nist.gov/vuln/detail/CVE-2024-38063)
