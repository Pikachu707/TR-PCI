<div align="center">

# TR-PCI / R-CSDA

### Topology-Regularized Causal Backbone Inference & Reverse Semantic Deviation Analysis for Encrypted C2 Traceback

*A kernel-to-graph pipeline for provenance-based attack reconstruction*

</div>

<p align="center">
  <img width="861" height="520" alt="TR-PCI / R-CSDA interactive dashboard" src="https://github.com/user-attachments/assets/339032e4-8026-4b5f-ab3f-31be01681437" />
</p>

---

## Overview

This repository contains a two-stage system for reconstructing and explaining attacker behavior from raw kernel telemetry:

1. **Full-kernelspace eBPF auditing** (`ebpf_probe.py`) — a container-aware sensor that captures process, file, and network activity directly from the kernel, with no reliance on userspace hooking.
2. **TR-PCI + R-CSDA analysis engine** (`tr-pci-rcsda.py`) — a graph-based inference pipeline that ingests the resulting audit logs, extracts a *causal backbone* of the provenance graph, and performs reverse semantic traceback to isolate attacker-relevant subgraphs, surfaced through an interactive web dashboard.

Together they form an end-to-end path from raw syscalls to an explainable, analyst-facing attack graph — built for identifying command-and-control (C2) activity and other adversarial behavior hidden inside high-volume host and network telemetry.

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
┌─────────────────┐     ┌───────────────────┐     ┌──────────────────────┐     ┌───────────────────┐
│   ebpf_probe.py  │ --> │  audit_HH.json     │ --> │  tr-pci-rcsda.py      │ --> │  Interactive        │
│  (kernel sensor) │     │  (rotating logs)   │     │  TR-PCI backbone +    │     │  dashboard (HTTP)   │
│                  │     │                    │     │  R-CSDA traceback     │     │                     │
└─────────────────┘     └───────────────────┘     └──────────────────────┘     └───────────────────┘
```

## Repository Structure

| File | Description |
|---|---|
| `ebpf_probe.py` | Full-kernelspace eBPF sensor built on BCC; captures process, file, and network events into rotating JSON logs |
| `tr-pci-rcsda.py` | Offline analysis engine: ingests audit logs, runs TR-PCI backbone extraction and R-CSDA traceback, and serves the interactive dashboard |
| `dashboard.html.zip` | Packaged front-end assets for the dashboard |
| `attack scenario.pdf` | Reference walkthrough of an example attack scenario reconstructed by the pipeline |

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

## Disclaimer

This project is a research prototype released in support of academic work on provenance-based intrusion detection. It is intended for use in controlled, authorized environments (e.g., testbeds, sandboxed VMs) and has not been hardened for production deployment.


<img width="861" height="520" alt="截屏2026-07-30 21 38 08" src="https://github.com/user-attachments/assets/339032e4-8026-4b5f-ab3f-31be01681437" />
