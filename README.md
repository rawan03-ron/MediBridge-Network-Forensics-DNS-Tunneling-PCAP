# 🌐 Network Forensics Investigation Report: MediBridge Clinic PCAP Analysis

**Lead Investigator:** Rawan Semrin  
**Program:** NCSC — Masar Cybersecurity Training (Network Forensics & Packet Analysis)  
**Forensic Suite:** `Wireshark` & Linux CLI (`base64`)  
**Evidence Source:** `medi_clinics_2025-10-16.pcap` (Clinics `VLAN 30` Egress — `10.10.30.57` / `CLN-WS-19`)  
**Classification:** `TLP:WHITE` — Educational & Forensic Portfolio Case Study  

---

## 1. Triage Summary & Capture Scope

* **Capture Window (`UTC`):** `2025-10-16 04:18:00 UTC` to `04:35:12 UTC`
* **Vantage Point:** North-south perimeter egress of Clinics `VLAN 30` (`10.10.30.0/24`, DNS resolver `10.10.30.10`).
* **Compromised Endpoint Identified:** Workstation **`CLN-WS-19`** (`10.10.30.57`), reported "slow" by clinical staff around `04:20 UTC`.
* **Initial Signals:** Immediate anomalous DNS queries to external lookalike domains (`assets.medibridge-cdn.net`, `billing-portal.care`, `api.sync-checkup.com`), followed by cleartext HTTP payload staging (`word_macro.txt`), periodic C2 check-ins, and high-frequency `DNS TXT` exfiltration.

---

## 2. Reconciled Packet Timeline (`UTC`)

| Time (`UTC`) | Protocol / Flow | Operational Objective | Forensic Observation |
| :---: | :--- | :--- | :--- |
| **`04:18:00`** | `DNS` (`A`) | Infrastructure Resolution | `10.10.30.57` queries internal DNS (`10.10.30.10`) for `assets.medibridge-cdn.net`, `api.sync-checkup.com`, and `billing-portal.care`. |
| **`04:18:01`** | `HTTP` (`GET`) | Payload Staging | `TCP` 3-way handshake (`49500` ➔ `80`) with `172.67.139.19`, requesting `GET /helpers/word_macro.txt HTTP/1.1`. |
| **`04:18:02`** | `HTTP 200 OK` | Stage-1 Delivery | Server `172.67.139.19` delivers `word_macro.txt` (`41 bytes`, `text/plain`) containing `"Macro bootstrap ok"` and `FLAG{HTTP_HELPER_7A2}`. |
| **`04:18:05`** | `HTTP/S` | C2 Initialization | Initial beacon check-in sent to `api.sync-checkup.com` (`/checkin?id=CLN-WS-19&seq=0`). |
| **`04:18:15`** | `HTTP/S` | Periodic C2 Beaconing | Automated check-ins continue at fixed **`10-second` intervals** (`Periodicity: 10s IAT`). |
| **`04:20:12`** | `DNS` (`TXT`) | Covert Data Exfiltration | High-frequency `DNS TXT` queries (`~120+` packets) initiated to randomized subdomains of `billing-portal.care`. |
| **`04:35:10`** | `TCP` (`FIN/ACK`) | Session Teardown | Outbound TCP session closed cleanly via `FIN, ACK` sequence. |

<p align="center">
  <img src="images/01-initial-dns-http-traffic.jpg" alt="Initial DNS and HTTP Traffic in Wireshark" width="850" />
</p>
<p align="center">
  <img src="images/02-tcp-http-session-flow.jpg" alt="TCP and HTTP Session Flow to Malicious Server" width="850" />
</p>
---

## 3. Technical Evidence & Deep Packet Analysis

### 3.1 HTTP Object Reconstruction (`word_macro.txt`)
* **Exported Object:** `word_macro.txt` (`GET /helpers/word_macro.txt HTTP/1.1` — `Host: assets.medibridge-cdn.net`)
* **MIME Type & Size:** `text/plain` | `41 bytes`
* **Payload Content & Marker:** `"Macro bootstrap ok"` followed by **`FLAG{HTTP_HELPER_7A2}`**

<p align="center">
  <img src="images/03-follow-http-stream-flag.png" alt="Follow HTTP Stream Payload and Flag" width="850" />
</p>

### 3.2 C2 Beaconing Characterization
* **Client Endpoint:** `10.10.30.57` (`CLN-WS-19`)
* **C2 Server & Host:** `api.sync-checkup.com`
* **URI Structure:** `/checkin?id=CLN-WS-19&seq=<counter>`
* **Cadence & Operational Analysis:** Inter-arrival time (`IAT`) analysis confirms a rigid **`10.0-second` polling interval**, indicative of an automated, unjittered C2 implant awaiting interactive tasking.

### 3.3 DNS Tunneling & Covert Exfiltration Analysis
While baseline clinic DNS traffic consists of standard `A/AAAA` lookups to internal EHR/PACS resolvers, `CLN-WS-19` generated a sustained burst of high-entropy `DNS TXT` queries (`TTL: 0`) to `billing-portal.care`.

* **Top-5 FQDNs by Query Count:**
  1. `*.billing-portal.care` (`~120` queries — covert DNS tunneling channel)
  2. `api.sync-checkup.com` (`45` queries — C2 beacon resolution)
  3. `assets.medibridge-cdn.net` (`12` queries — payload staging host)
  4. `medibridge-cdn.net` (`8` queries — apex domain lookups)
  5. `sync-checkup.com` (`5` queries — C2 apex lookups)
* **Estimated Exfiltrated Volume:** `~3.2 KB` transmitted across `120+` `DNS TXT` packets.
* **Decoded Representative Sample (`Base64`):**
  ```bash
  echo "VGhpcyBpcyBhIGxhYiBjaHVuayB3aXRoIGEgZmxhZy4=" | base64 -d
  # Output: This is a lab chunk with a flag.
  ```
* **DNS Exfiltration Flag:** **`FLAG{DNS_DRIP_3C1}`** (observed in `TXT` record responses for `izgecr33irhfgx2ekjevaxztimyx2.x2.billing-portal.care`).

<p align="center">
  <img src="images/04-dns-txt-tunneling-flag.jpg" alt="Wireshark DNS TXT Tunneling Flag" width="850" />
</p>
<p align="center">
  <img src="images/05-base64-payload-decoded.png" alt="Base64 Decoded DNS Exfiltration Chunk" width="850" />
</p>

---

## 4. Indicators of Compromise (IoCs) & Flag Sheet

### Recovered Flag Sheet
* **Flag 1 (HTTP Staging Object):** `FLAG{HTTP_HELPER_7A2}`
* **Flag 2 (DNS Tunneling Channel):** `FLAG{DNS_DRIP_3C1}`

### Consolidated Network IoC Table

| Indicator Type | Value / Pattern | Role & Context |
| :--- | :--- | :--- |
| **Compromised Host IP** | `10.10.30.57` (`CLN-WS-19`) | Infected Clinics `VLAN 30` workstation |
| **Staging Server IP** | `172.67.139.19` (`TCP/80`) | Hosted `/helpers/word_macro.txt` |
| **Staging Domain** | `assets.medibridge-cdn[.]net` | Spoofed CDN domain delivering macro helper |
| **C2 Domain & URI** | `api.sync-checkup[.]com` (`/checkin?id=CLN-WS-19&seq=`) | Periodic 10s C2 beacon server |
| **Exfiltration Domain** | `billing-portal[.]care` (`DNS TXT`) | Covert DNS tunneling exfiltration endpoint |

---

## 5. Risk Assessment & Network-Centric Containment

### Risk Assessment
* **Risk Level:** **High.** Confirmed two-way C2 channel and active covert exfiltration (`~3.2 KB`) from a clinical VLAN workstation with potential adjacency to patient scheduling (`EHR`) and imaging (`PACS`) systems.

### Immediate Network-Only Containment Steps
1. **Switch-Port / VLAN Isolation:** Immediately quarantine `10.10.30.57` (`CLN-WS-19`) at the access switch / VLAN ACL layer to halt east-west and north-south traffic.
2. **DNS Sinkholing:** Sinkhole `billing-portal.care`, `api.sync-checkup.com`, and `assets.medibridge-cdn.net` on the Clinics DNS resolver (`10.10.30.10`).
3. **Firewall State Termination:** Block `172.67.139.19` at the perimeter firewall and purge all active state-table sessions originating from `10.10.30.57`.

### Network-Centric Process Improvements
1. **DNS Egress Governance & RPZ Inspection:** Enforce Response Policy Zones (`RPZ`) on internal DNS resolvers and restrict unauthorized direct external DNS (`UDP/TCP 53`) or anomalous `TXT` query bursts from clinical subnets.
2. **Strict Egress Proxy & Domain Categorization:** Route all Clinics VLAN web egress through an authenticating HTTP/S proxy that blocks newly registered domains (`NRDs`) and uncategorized lookalike healthcare domains.
