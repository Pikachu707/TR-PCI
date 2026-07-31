<div align="center">
  <img src="./logo.svg" width="560" alt="TR-PCI logo">

  <br/>

  <p>
    <strong>Topology-Regularized Causal Inference for Points of Interest (POI) Identification</strong>
  </p>

  <p>
    <img alt="License" src="https://img.shields.io/badge/license-Research--Only-critical?style=flat-square">
    <img alt="Python" src="https://img.shields.io/badge/python-3.x-blue?style=flat-square">
    <img alt="Platform" src="https://img.shields.io/badge/platform-Linux%20%7C%20eBPF-informational?style=flat-square">
    <img alt="Status" src="https://img.shields.io/badge/status-research%20prototype-yellow?style=flat-square">
  </p>
</div>

---

## Overview

TR-PCI is a two-stage system for reconstructing and explaining attacker behavior from raw kernel telemetry:

1. **Full-kernelspace eBPF auditing** (`ebpf_probe.py`) — a container-aware sensor that captures process, file, and network activity directly from the kernel, with no reliance on userspace hooking.
2. **TR-PCI + R-CSDA analysis engine** (`tr-pci-rcsda.py`) — a graph-based inference pipeline that ingests the resulting audit logs, extracts a *causal backbone* of the provenance graph, and performs reverse semantic traceback to isolate attacker-relevant subgraphs, surfaced through an interactive web dashboard.

## Key Features

**Kernel-space audit sensor**
- 🐳 Container-aware: tracks cgroup ID to distinguish host vs. Docker-originated activity, with automatic veth/docker0 interface discovery
- 🚀 Process execution capture (`execve`, full command + arguments)
- 📁 File monitoring (`openat`, read/write activity)
- 🔌 Network auditing across L3/L4 headers with L7 payload parsing (HTTP, DNS, MySQL, etc.)
- 👻 Fileless-malware detection via `memfd_create`
- 💉 Code-injection detection via `ptrace`
- 🗑️ Anti-forensics detection via `unlinkat` (deletion attempts)
- ⚠️ Privilege-escalation alerts on UID changes / `setuid`
- 💾 Automatic log rotation into `YYYY-MM-DD/audit_HH.json` shards

**Graph inference engine**
- **TR-PCI** (Topology-Regularized Causal Backbone Inference): combines PageRank centrality and betweenness on the provenance graph to compute a per-node causal "mass," then extracts the high-signal *causal backbone* of the graph via percentile thresholding — separating structurally important activity from noise without discarding any nodes.
- **R-CSDA** (Reverse Context-Aware Semantic Deviation Analysis): performs MinHash-based semantic tokenization over node context, then traces backward from points of interest (POIs) along the causal backbone to reconstruct attacker paths — including memory-only execution, injection, and shellcode indicators.
- **Interactive dashboard**: a self-contained HTML/JS front end (served locally) for exploring the resulting graph — click-to-isolate context, physics-based layout, and a threat-type legend (C2 nodes, causal backbone, memfd/ptrace/mmap indicators).

## Architecture

```
┌──────────────────┐     ┌────────────────────┐     ┌────────────────────────┐     ┌────────────────────┐
│   ebpf_probe.py   │ --> │   audit_HH.json     │ --> │   tr-pci-rcsda.py       │ --> │   Interactive        │
│  (kernel sensor)  │     │  (rotating logs)    │     │  TR-PCI backbone +      │     │   dashboard (HTTP)   │
│                   │     │                     │     │  R-CSDA traceback       │     │                     │
└──────────────────┘     └────────────────────┘     └────────────────────────┘     └────────────────────┘
```

## Repository Structure

| File | Description |
|---|---|
| `ebpf_probe.py` | Full-kernelspace eBPF sensor built on BCC; captures process, file, and network events into rotating JSON logs |
| `tr-pci-rcsda.py` | Offline analysis engine: ingests audit logs, runs TR-PCI backbone extraction and R-CSDA traceback, and serves the interactive dashboard |
| `dashboard.html.zip` | Packaged front-end assets for the dashboard |
| `attack scenario.pdf` | Reference walkthrough of an example attack scenario reconstructed by the pipeline |
| `CAMPAIGN_DOSSIER.md` | Ground-truth cross-reference for 15 validated real-world attack campaigns (A1–A15), mapping each to its raw audit log and public CVE/threat-intel references |
| `logo.svg` | Project logo |
| `LICENSE` | Research-only, non-commercial license terms |

## Requirements

- Linux with kernel support for eBPF/BCC (tested on standard distributions with `bcc-tools`)
- Python 3
- [`bcc`](https://github.com/iovisor/bcc) Python bindings
- [`python-igraph`](https://python.igraph.org/) (required for TR-PCI/R-CSDA graph computation; the analysis engine degrades gracefully with a warning if unavailable)

```bash
pip install python-igraph
# BCC must be installed via your distribution's package manager, e.g.:
sudo apt install bpfcc-tools python3-bpfcc
```

## Usage

**1. Capture kernel telemetry** (requires root):

```bash
sudo python3 ebpf_probe.py -i <interface> -o ./audit_logs
```

- `-i / --iface` — network interface to monitor (optional; auto-detected if omitted)
- `-o / --output` — base directory for rotating audit logs (default: current directory)

**2. Run the analysis engine and launch the dashboard:**

```bash
python3 tr-pci-rcsda.py "./audit_logs/**/audit_*.json"
```

This computes the TR-PCI causal backbone and R-CSDA traceback over the ingested logs, generates `tr-pci-rcsda.html`, and starts a local web server (default port `8000`) hosting the interactive graph.

## Ground-Truth Validation

TR-PCI's detection results are cross-validated against **15 confirmed real-world attack campaigns (A1–A15)**, each traced to a specific raw audit log and independently corroborated against public CVE records and vendor threat-intel reporting — spanning Log4j, Docker API abuse, ActiveMQ RCE, the Condi/Orbit botnet, telnetd RCE, and more.

See [`CAMPAIGN_DOSSIER.md`](./CAMPAIGN_DOSSIER.md) for the full per-campaign breakdown, evidence mapping, and reference citations.

## Dataset

A full telemetry dataset used in our evaluation is released via **Zenodo** (~70 GB uncompressed). It includes raw eBPF audit logs and reconstructed provenance graphs for the attack scenarios documented in `attack scenario.pdf` and cross-referenced in the [Ground-Truth Validation](#ground-truth-validation) dossier above.

| | |
|---|---|
| **Size** | ~70 GB (decompressed) |
| **Contents** | Raw audit logs, rotated JSON shards, reconstructed graph snapshots |
| **Access** | will be released after peer-review |

<img width="861" height="520" alt="TR-PCI / R-CSDA interactive dashboard" src="https://github.com/user-attachments/assets/591dccc5-0ada-41d6-a3e4-4320b68ecff3" />

> The dataset is released under the same research-only terms as this repository — see [License](#license).

## Citation

If you use this code or dataset in your research, please cite the associated paper. A full citation entry will be added here upon publication.

## License

This project is released under a **Research Use Only** license — see [`LICENSE`](./LICENSE) for full terms.

In short:
- ✅ Free to use, modify, and redistribute for **academic and non-commercial research purposes**.
- ❌ **Commercial use is not permitted** without prior written permission from the authors.
