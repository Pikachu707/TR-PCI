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
2. **(v1) TR-PCI + R-CSDA analysis engine** (`tr-pci-rcsda(v1).py`) — a graph-based inference pipeline that ingests the resulting audit logs, extracts a *causal backbone* of the provenance graph, and performs reverse semantic traceback to isolate attacker-relevant subgraphs, surfaced through an interactive web dashboard.
3. **(v2) TR-PCI + R-CSDA analysis engine** (`tr-pci-rcsda(v2).py`) - the version we used in production environments.

Both v1 and v2 can run on the released dataset.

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
| `TETHER-15_Dataset_Description_and_Ground_Truth.pdf` | Documentation of the TETHER-15 dataset: campaigns, data format, label definitions, and the complete ground truth (see [Dataset](#dataset-tether-15)) |
| `CAMPAIGN_DOSSIER.md` | Ground-truth cross-reference for 15 validated real-world attack campaigns (A1–A15), mapping each to its raw audit log and public CVE/threat-intel references |
| `baselines/CAPTAIN.py` | Baseline reproduction: differentiable tag-propagation provenance analysis |
| `baselines/CONTEXTS.py` | Baseline reproduction: semantic (Sigma + CVE + SBERT) provenance triage |
| `baselines/DEPCOMM.py` | Baseline reproduction: random-walk embedding + overlapping community summarization |
| `baselines/HOLMES.py` | Baseline reproduction: MITRE ATT&CK kill-chain scenario graph construction |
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

## Baseline Reproductions

To situate TR-PCI/R-CSDA against prior provenance-based detection work, this repository includes standalone, from-scratch reproductions of four representative baselines. Each script ingests the same rotated eBPF audit logs as `tr-pci-rcsda.py`, applies the baseline's core detection algorithm, and renders its own interactive HTML visualization plus a plain-text alert report — so results can be compared directly against TR-PCI/R-CSDA on the same input data.

| Script | Baseline idea | Core mechanism | Output |
|---|---|---|---|
| `baselines/CAPTAIN.py` | Differentiable tag-propagation provenance analysis | A small PyTorch model learns per-entity initial integrity tags, per-edge-type propagation rates, and per-edge-type alarm thresholds via gradient descent over the provenance graph; anomalous events are those whose learned tag falls below their learned threshold | `captain.html` (context-isolation graph viewer), `captain.txt` |
| `baselines/CONTEXTS.py` | Semantic, knowledge-base-grounded triage | Sigma rule matching flags candidate points of interest (POIs), which are then scored for relevance against a CVE knowledge base using SBERT sentence embeddings (cosine similarity); the graph is pruned to POIs plus the shortest paths connecting them | `contexts.html` (Sigma/CVE-tagged graph viewer) |
| `baselines/DEPCOMM.py` | Graph summarization via community structure | Hierarchical random walks over the provenance graph feed a Word2Vec (SkipGram) model to learn process embeddings; Fuzzy C-Means clustering assigns processes (and their neighboring resources) to possibly-overlapping communities, which are then compressed (redundant sibling-process merging) and ranked via a 4-dimensional InfoPath score (POI relevance, I/O role, node uniqueness, path length decay) | `depcomm.html` (per-community dashboard), `depcomm.txt` |
| `baselines/HOLMES.py` | MITRE ATT&CK kill-chain correlation | A large ATT&CK rule set (Reconnaissance → Impact) tags POI nodes; causally-connected POIs are grouped into High-level Scenario Graphs (HSGs) using full descendant/ancestor reachability (not just shortest path), and a kill-chain state machine only credits a tactic toward the severity score if it is either a foundational-phase action or has a causally active upstream tactic — pruning graphs below a severity threshold | `holmes.html` (ranked HSG viewer), `holmes.txt` |

All four scripts share the same log-parsing conventions as the main sensor pipeline (process/file/network node types, `p_`/`f_`/`n_` ID prefixes), so their output can be cross-checked node-for-node against TR-PCI/R-CSDA's own causal backbone on the campaigns listed in [`CAMPAIGN_DOSSIER.md`](./CAMPAIGN_DOSSIER.md).

## Dataset: TETHER-15

TR-PCI is evaluated on **TETHER-15**, a host–network provenance dataset of 15 in-the-wild Linux intrusions (A1–A15). Each campaign was rebuilt from its SOC-adjudicated lineage and re-executed against a vulnerable copy of the original service on one host in an isolated cyber range. The attack side keeps the original indicators of compromise; the benign background is synthetic, and no production telemetry is included.

| | |
|---|---|
| **DOI** | [10.5281/zenodo.21700652](https://doi.org/10.5281/zenodo.21700652) |
| **Documentation** | [`TETHER-15_Dataset_Description_and_Ground_Truth.pdf`](./TETHER-15_Dataset_Description_and_Ground_Truth.pdf) |
| **Campaigns** | 15 intrusions through 6 public CVEs (Log4j, Docker Engine API, Laravel Livewire, Next.js, telnetd, ActiveMQ), observed 13 Jan – 13 Feb 2026 |
| **Streams** | Host system calls and L7 network events from one kernel observation point, each flow bound to its owning process |
| **Layout** | One folder per day with hourly `audit_HH.json` files, the same layout that `ebpf_probe.py` writes |
| **Ground truth** | 304 labels on processes, files, flows, and process groups, listed in the documentation |
| **Access** | Restricted during anonymous review; access can be requested on the Zenodo record page |

The documentation is the reference for the ground truth. It gives the date folder and hourly file in which each campaign begins, the record format, the label definitions, a lineage diagram and the complete label table for every campaign, and the attacker indicators (defanged in the document, unaltered in the data). Do not connect to these indicators.

To run TR-PCI/R-CSDA on the dataset, point the engine at the extracted folders:

```bash
python3 "tr-pci-rcsda(v2).py" "./TETHER-15/**/audit_*.json"
```

Because the benign background is synthetic and comes from one host, precision and alert volume measured on TETHER-15 are not expected to match figures from a production fleet.

> The dataset is released under the same research-only terms as this repository — see [License](#license).

## Ground-Truth Validation

TR-PCI's results are checked against the 15 campaigns of TETHER-15. The labels come from the [dataset documentation](./TETHER-15_Dataset_Description_and_Ground_Truth.pdf). [`CAMPAIGN_DOSSIER.md`](./CAMPAIGN_DOSSIER.md) adds, for each campaign, the public CVE records and vendor threat-intel reports that independently corroborate it.

<img width="861" height="520" alt="TR-PCI / R-CSDA interactive dashboard" src="https://github.com/user-attachments/assets/591dccc5-0ada-41d6-a3e4-4320b68ecff3" />

## Citation

If you use the dataset, please cite its Zenodo record:

```bibtex
@dataset{tether15_2026,
  title     = {{TETHER-15}: A Host--Network Provenance Dataset of 15 Real-World Linux Intrusions},
  author    = {Anonymous},
  year      = {2026},
  version   = {1.0},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.21700652},
  url       = {https://doi.org/10.5281/zenodo.21700652}
}
```

A citation entry for the TR-PCI paper will be added here upon publication.

## License

This project is released under a **Research Use Only** license — see [`LICENSE`](./LICENSE) for full terms.

In short:
- ✅ Free to use, modify, and redistribute for **academic and non-commercial research purposes**.
- ❌ **Commercial use is not permitted** without prior written permission from the authors.
