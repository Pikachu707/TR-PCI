[&larr; Back to TR-PCI overview](./README.md)

# Ground-Truth Campaign Dossier (A1–A15)

**Sources reconciled in this document:**
1. `attack_scenario.pdf` — raw SIEM/eBPF provenance-graph screenshots (audit-06/07/10/12/14/17/18/21/23.json)
2. `TR-PCI.pdf` — *"Topology-Regularized Causal Inference for Points of Interest (POI) Identification"*, Table 1(B), Table 2, Fig. 4–7, Fig. 9–12
3. Public vulnerability advisories and vendor threat-intel reports (current as of 2026-07-22)

This README is the single cross-reference point: for each of the 15
confirmed campaigns (A1–A15), it shows which raw audit file backs it, what
the paper reports about it, and which public reference(s) independently
corroborate the CVE/malware family.

---

## How to read this table

| Column | Meaning |
|---|---|
| **A-ID** | Campaign ID from paper Table 1B |
| **CVE / Threat Family** | As labeled in the paper |
| **Raw SIEM File** | Audit JSON file in `attack_scenario.pdf` that contains the forensic evidence |
| **Screenshot Evidence** | What was actually visible in the raw provenance-graph screenshot |
| **Local Precision (Ours)** | TR-PCI & R-CSDA's local window detection precision (paper Table 1B) |
| **Ref.** | Citation number(s) — see **References** section below |

---

## Master Table (A1–A15)

| A-ID | CVE / Threat Family | Raw SIEM File | Screenshot Evidence | Local Precision (Ours) | Ref. |
|---|---|---|---|---|---|
| **A1** | CVE-2017-5645 (LOG4J) | `audit-17.json` (2026-01-13) | IOC `178.16.52(.)208`, domain `rootcanary(.)com` | 0.880 | [1]–[3] |
| **A2** | CVE-2024-4110 (DOCKER) | `audit-06.json` (2026-01-14) | `portainer`/`sh` stealth-chain node, IOC `45.59.101(.)178` | 0.850 | [4]–[7] |
| **A3** | CVE-2025-54068 (LIVEWIRE) | `audit-07.json` (2026-01-14) | IOC `178.128.242(.)134`, tagged "Mirai malware" | 0.910 | [8]–[10] |
| **A4** | CVE-2025-55182 (NEXTJS) | `audit-18.json` (2026-01-14) | Command line captured verbatim: `/bin/chmod 777 logicdr.sh`; IOC `193.142.147(.)209` | 0.890 | [11]–[15] |
| **A5** | Condi/Orbit Botnet | `audit-10.json` (2026-01-15), parts 00–07 | Repeated `dropbear` spawns; Stealth-C2 IOCs `83.168.105(.)129`, `15.184.16(.)243`, `91.108.9(.)49`, `162.19.37(.)118`, `171.225.223(.)29`, `191.96.229(.)137`, `96.30.193(.)133`, `46.205.203(.)114`, `83.168.94(.)237` | 0.860 | [16]–[18] |
| **A6** | CoinMiner Campaign (wgOh1s3 & lrt → poop[.]me) | `audit-10.json`, "CoinMiner" + "Possible botnet Activities" segments | Same file as A5 — reflects the wgOh1s3 pivot in paper Fig. 6 (Condi dropper → wgOh1s3 hub → lrt cryptominer) | 0.840 | [17] |
| **A7** | CVE-2025-55182 (NEXTJS) | `audit-12.json` (2026-01-16) | Command line captured verbatim: `/usr/bin/chmod +x [script].sh`; PID 2248793 | 0.920 | [12]–[14] |
| **A8** | CoinMiner Variant (dab593mn & lrt → api.snavpcraft[.]io) | `audit-14.json` (2026-01-18) | "Stealth C2/Hidden C2 Sink" node, IOC `85.234.131(.)209`; `portainer` process chain | 0.870 | [19], [20] |
| **A9** | CVE-2024-4110 (DOCKER) | `audit-14.json` (2026-01-18) — same file as A8, captioned "Docker and CoinMiner Variant" | Docker exploitation chain preceding the coinminer drop; paper groups A6–A8 as "Mixed RCE & CoinMiner" | 0.850 | [4]–[7] |
| **A10** | CVE-2026-24061 (TELNETD) | `audit-23.json` (2026-02-04) | Large starburst fan-out from single telnetd-exploited host; crontab-based persistence | 0.880 | [21]–[25] |
| **A11** | CVE-2026-24061 (TELNETD) | `audit-12.json` (2026-02-05) | Second starburst graph, red Shellcode(RWX) edge, consistent with xmrig hand-off | 0.860 | [21], [23], [26] |
| **A12** | CVE-2023-46604 (ACTIVEMQ) | `audit-21.json` (2026-02-13) | Root of the ActiveMQ graph; `C1 CompilerThread` and `softirq` nodes visible in same file | 0.910 | [27]–[29] |
| **A13** | CVE-2023-46604 (ACTIVEMQ) | `audit-21.json` — same file as A12/A14/A15 | `rondo`/`rando`-named process branch, `ptrace` target PIDs 459/461 (T1055.008) | 0.900 | [27], [30], [31] |
| **A14** | CVE-2023-46604 (ACTIVEMQ) | `audit-21.json` | Node explicitly labeled `C1 CompilerThread`, red Shellcode(RWX) edge — the fileless case in Section 3.3 | 0.830 | [27], [32] |
| **A15** | CVE-2023-46604 (ACTIVEMQ) | `audit-21.json` | Node explicitly labeled `softirq`, RWX shellcode edge — also named in Section 3.3 | 0.840 | [27], [32], [33] |

**Average Local Precision (A1–A15): 0.873** — recall was 0.96 at the temporal-window level, with all 15/15 campaigns detected (see paper Table 1A/1B).

---

## Campaign Family Grouping

| Threat Family | A-IDs | Raw Audit File(s) |
|---|---|---|
| Mixed Container RCE & Botnet | A1–A4 | `audit-17.json`, `audit-06.json`, `audit-07.json`, `audit-18.json` |
| Condi/Orbit Botnet | A5 | `audit-10.json` |
| Mixed RCE & CoinMiner | A6–A8 | `audit-10.json` (CoinMiner segment), `audit-14.json` |
| CVE-2024-4110 (Docker) | A9 | `audit-14.json` |
| Telnetd RCE | A10–A11 | `audit-23.json`, `audit-12.json` (02-05) |
| ActiveMQ Fileless | A12–A15 | `audit-21.json` |

---

## References

### CVE-2017-5645 Detail — A1

| Hyperlink | Resource |
|---|---|
| [1] https://nvd.nist.gov/vuln/detail/CVE-2017-5645 | US Government Resource |
| [2] https://github.com/pimps/CVE-2017-5645/blob/master/log4j%20advisory.txt | Third Party Advisory, Exploit |
| [3] https://access.redhat.com/errata/RHSA-2017:1801 | Vendor Advisory, Patch |

### CVE-2024-4110 / CVE-2024-41110 Detail — A2, A9

| Hyperlink | Resource |
|---|---|
| [4] https://nvd.nist.gov/vuln/detail/CVE-2024-41110 | US Government Resource |
| [5] https://www.akamai.com/blog/security-research/new-malware-targeting-docker-apis-akamai-hunt | Third Party Advisory |
| [6] https://www.bleepingcomputer.com/news/security/exposed-docker-apis-continue-to-be-used-for-cryptojacking/ | Press/Media Coverage |
| [7] https://www.securityweek.com/exposed-docker-apis-likely-exploited-to-build-botnet/ | Press/Media Coverage |

### CVE-2025-54068 Detail — A3

| Hyperlink | Resource |
|---|---|
| [8] https://nvd.nist.gov/vuln/detail/CVE-2025-54068 | US Government Resource |
| [9] https://github.com/advisories/GHSA-29cq-5w36-x7w3 | Vendor Advisory, Patch |
| [10] https://www.synacktiv.com/en/publications/livewire-remote-command-execution-through-unmarshaling | Third Party Advisory, Exploit |

*Mirai malware sample (paper reference [45]):* https://www.joesandbox.com/analysis/1849501/0/html — VDB Entry

### CVE-2025-55182 / CVE-2025-66478 Detail — A4, A7

| Hyperlink | Resource |
|---|---|
| [11] https://nvd.nist.gov/vuln/detail/CVE-2025-55182 | US Government Resource |
| [12] https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components | Vendor Advisory |
| [13] https://cloud.google.com/blog/topics/threat-intelligence/threat-actors-exploit-react2shell-cve-2025-55182 | Third Party Advisory |
| [14] https://www.microsoft.com/en-us/security/blog/2025/12/15/defending-against-the-cve-2025-55182-react2shell-vulnerability-in-react-server-components/ | Third Party Advisory |
| [15] https://unit42.paloaltonetworks.com/cve-2025-55182-react-and-cve-2025-66478-next/ | Third Party Advisory |

### CVE-2023-1389 Detail (Condi/Orbit Botnet origin vector) — A5, A6

| Hyperlink | Resource |
|---|---|
| [16] https://nvd.nist.gov/vuln/detail/CVE-2023-1389 | US Government Resource |
| [17] https://www.fortinet.com/blog/threat-research/condi-ddos-botnet-spreads-via-tp-links-cve-2023-1389 | Third Party Advisory |
| [18] https://eclypsium.com/blog/condibot-monaco-malware-network-infrastructure/ | Third Party Advisory |

*Background:* https://isc.sans.edu/diary/30418 — Third Party Advisory

### CoinMiner Variant Detail (no CVE — technique-class reference) — A8

| Hyperlink | Resource |
|---|---|
| [19] https://www.trendmicro.com/en_us/research/21/k/compromised-docker-hub-accounts-abused-for-cryptomining-linked-t.html | Third Party Advisory |
| [20] https://securityonline.info/beyond-cryptominers-a-new-malware-strain-is-hijacking-exposed-docker-apis/ | Press/Media Coverage |

### CVE-2026-24061 Detail — A10, A11

| Hyperlink | Resource |
|---|---|
| [21] https://nvd.nist.gov/vuln/detail/CVE-2026-24061 | US Government Resource |
| [22] https://www.offsec.com/blog/cve-2026-24061/ | Third Party Advisory |
| [23] https://www.safebreach.com/blog/safebreach-labs-root-cause-analysis-and-poc-exploit-for-cve-2026-24061/ | Third Party Advisory, Exploit |
| [24] https://www.cyber.gc.ca/en/alerts-advisories/al26-002-vulnerability-affecting-gnu-inetutils-telnetd-cve-2026-24061 | US Government Resource |
| [25] https://www.picussecurity.com/resource/blog/cve-2026-24061-critical-telnetd-flaw-grants-root-access | Third Party Advisory |
| [26] https://www.txone.com/blog/cve-2026-24061-gnu-inetutils-telnet-exploitation/ | Third Party Advisory |

### CVE-2023-46604 Detail — A12–A15

| Hyperlink | Resource |
|---|---|
| [27] https://nvd.nist.gov/vuln/detail/CVE-2023-46604 | US Government Resource |
| [28] https://www.rapid7.com/blog/post/2023/11/01/etr-suspected-exploitation-of-apache-activemq-cve-2023-46604/ | Third Party Advisory |
| [29] https://community.greenbone.net/blog/cve-2023-46604-apache-activemq-actively-exploited-for-rce/ | Third Party Advisory |
| [30] https://arcticwolf.com/resources/blog/tellmethetruth-exploitation-of-cve-2023-46604-leading-to-ransomware/ | Third Party Advisory |
| [31] https://www.cybereason.com/blog/beware-of-the-messengers-exploiting-activemq-vulnerability | Third Party Advisory |
| [32] https://www.trendmicro.com/en_us/research/23/k/cve-2023-46604-exploited-by-kinsing.html | Third Party Advisory |
| [33] https://www.sonicwall.com/blog/apache-activemq-remote-code-execution-cve_2023_46604 | Third Party Advisory |
