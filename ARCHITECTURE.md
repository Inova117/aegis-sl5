# AEGIS-SL5 — System Architecture & Formal Specification

> **Proof-Carrying Threat Intelligence & Probabilistic Attack-Graph Engine for Frontier AI Data Centers (RAND SL1–SL5)**

---

## 1. Research Thesis & Problem Statement

**Central Question (Apart Research x Security Level 5):**
*"Can LLMs scale up threat intelligence and threat modelling for AI data centres facing nation-state attackers?"*

Frontier AI laboratories protecting multi-terabyte model weights against **Operational Capacity 5 (OC5)** nation-state adversaries (RAND *Securing AI Model Weights*, Nevo et al. 2024) face an asymmetric scalability bottleneck:
1. **Epistemic Failure of Unconstrained LLMs:** Standard LLMs hallucinate CVEs, misapply MITRE ATT&CK / ATLAS techniques across hardware/software layers, invent physically impossible exfiltration timelines (e.g., exfiltrating 1.4 TB of FP8 weights over DNS tunneling in hours), and emit uncalibrated probabilities that fail CISO/auditor scrutiny.
2. **Siloed Public Intelligence:** Authoritative feeds (MITRE ATLAS, MITRE ATT&CK Enterprise STIX 2.1, CISA KEV, NVD) are disconnected from the physical and logical topology of GPU superclusters (BMC/IPMI, NVLink/NVSwitch, InfiniBand RDMA, Slurm/Kubernetes, Lustre/GPFS, HSM/KMS, Inference Fleets).
3. **Lack of Quantitative Trade-off Modeling:** Static STRIDE tables cannot answer operational SL5 questions such as: *"Given a $12M security budget and a strict ≤4% GPU training throughput overhead cap, which combination of Confidential Computing, HSM weight sharding, measured BMC boot, and RDMA egress controls minimizes OC5 breach probability?"*

**AEGIS-SL5 Thesis:** LLMs **can** scale frontier AI datacenter threat intelligence and threat modeling **if and only if** they are embedded inside a **Neuro-Symbolic Proof-Carrying Architecture**, where LLM/retrieval hypothesis generation is strictly decoupled from deterministic verification across six formal gates (source integrity, taxonomy alignment, topological reachability, exfiltration physics, probability calibration, and cryptographic Merkle provenance).

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    subgraph UPSTREAM["Authoritative Threat Intelligence Feeds (Live HTTPS + Pinned SHA-256 Snapshots)"]
        ATLAS["MITRE ATLAS (ATLAS.yaml)"]
        ATTACK["MITRE ATT&CK Enterprise (STIX 2.1)"]
        KEV["CISA KEV Catalog (JSON)"]
        CVE["AI Datacenter CVE / NVD Advisories"]
    end

    subgraph CORPUS["Verified Intelligence Store (src/intel)"]
        SYNC["scripts/sync-intel.ts & Runtime Sync"]
        HASH["SHA-256 Feed Manifest & Provenance Index"]
        BM25["Deterministic BM25 Semantic Retriever"]
    end

    subgraph ENGINE["Deterministic Mathematical Core (src/engine)"]
        TWIN["Multi-Layer AI DC Digital Twin (L0–L4)"]
        BAYES["Bayesian Attack Graph & Yen's K-Shortest Paths"]
        MC["Seeded 10,000-Trial Monte Carlo (Beta-PERT)"]
        PHYS["Exfiltration Bandwidth & Covert Channel Physics"]
        OPT["Stackelberg / Pareto SL5 Defense Optimizer"]
    end

    subgraph NEURO["Neuro-Symbolic Synthesis & 6-Gate Proof-Carrying Verifier"]
        PIPE["Synthesis Pipeline: Deterministic Local OR BYOK LLM (OpenAI/Anthropic/Gemini)"]
        G1["Gate 1: Source Existence & Entailment"]
        G2["Gate 2: MITRE Taxonomy Layer Alignment"]
        G3["Gate 3: Graph Topological Reachability"]
        G4["Gate 4: Shannon / Bandwidth Exfil Physics"]
        G5["Gate 5: Prior Calibration & Chain Monotonicity"]
        G6["Gate 6: SHA-256 Merkle Provenance Receipt"]
    end

    subgraph SURFACE["Operations Room & Evaluation Surface"]
        API["Hono REST API (src/server)"]
        UI["Palantir-Grade Tactical UI (React 19 + Precision SVG)"]
        BENCH["24-Scenario Empirical Benchmark Harness (src/benchmark)"]
        EXPORT["Cryptographic Audit Bundles (JSON / Markdown / SARIF)"]
    end

    UPSTREAM --> SYNC --> HASH --> BM25
    HASH --> BAYES
    TWIN --> BAYES --> MC
    TWIN --> PHYS
    BAYES --> OPT
    BM25 --> PIPE --> G1 --> G2 --> G3 --> G4 --> G5 --> G6
    TWIN --> G3
    PHYS --> G4
    G6 --> API
    MC --> API
    OPT --> API
    BENCH --> API
    API --> UI
    API --> EXPORT
```

---

## 3. Core Mathematical & Verification Formulations

### 3.1 Multi-Layer AI Data Center Digital Twin (L0–L4)
An AI supercluster is modeled as a directed weighted graph $G = (V, E, C)$, where each vertex $v \in V$ belongs to one of five architectural strata:
- **L0 — Physical & Facility:** Perimeter access, power/cooling telemetry, hardware receiving bay.
- **L1 — Silicon, Firmware & High-Speed Fabric:** OpenBMC/IPMI management plane, H100/B200 GPU + NVSwitch/NVLink domain, InfiniBand/RoCEv2 SmartNIC & switch fabric.
- **L2 — Cluster Orchestration & Storage Fabric:** Bastion/Jump hosts, Slurm/Kubernetes control plane, Lustre/GPFS parallel filesystem.
- **L3 — ML Runtime, Weights & Cryptography:** PyTorch/NCCL training workers, Checkpoint Object Store (**Crown Jewel**), HSM/KMS Root Keys (**Crown Jewel**), Triton/vLLM inference serving fleet.
- **L4 — Supply Chain & Human Operations:** CI/CD container build pipeline, Researcher/ML Engineer workstations, Third-party GPU vendor/contractor maintenance access.

### 3.2 Bayesian Posterior Edge Transition & K-Shortest Risk Paths
For an adversary of RAND Operational Capacity tier $k \in \{\text{OC1}, \dots, \text{OC5}\}$, each directed attack transition $e = (u \to v) \in E$ has:
- Prior success probability $p_0(e, k) \in (0, 1)$ calibrated to RAND OC1–OC5 capability tiers.
- Prior detection probability $d_0(e) \in (0, 1)$.
- Beta-PERT dwell time distribution $\tau(e) \sim \text{PERT}(t_{\min}, t_{\text{mode}}, t_{\max})$.

When active defensive controls $S \subseteq C$ apply to edge $e$ or node $v$, and live CISA KEV / critical CVEs $K_v$ affect components hosted on $v$, the posterior transition probability and detection rate update deterministically in log-odds (Bayesian likelihood ratio) space:
$$\text{logit}(p_{\text{post}}(e)) = \text{logit}(p_0(e, k)) + \sum_{cve \in K_v} \ln \text{LR}(cve) - \sum_{c \in S(e)} \Delta_{\text{hardening}}(c, e)$$
$$d_{\text{post}}(e) = 1 - (1 - d_0(e)) \prod_{c \in S(e)} (1 - \Delta_{\text{detect}}(c, e))$$

The stealth traversal probability of edge $e$ is $p_{\text{stealth}}(e) = p_{\text{post}}(e) \cdot (1 - d_{\text{post}}(e))$. Finding the top-$K$ highest-likelihood stealth attack paths from entry surface $V_{\text{entry}}$ to Crown Jewels $V_{\text{crown}}$ reduces to Yen's K-shortest path problem on edge weights $w(e) = -\ln p_{\text{stealth}}(e)$.

### 3.3 Seeded Monte Carlo Simulation (10,000 Trials)
Using a deterministic Mulberry32 PRNG (seeded for bit-exact reproducibility across runs), each Monte Carlo trial simulates an OC-$k$ adversary navigating the graph from entry surfaces toward weight exfiltration:
1. Samples per-edge Beta-PERT dwell times via exact Beta variate sampling ($\alpha = 1 + 4\frac{m-a}{b-a}$, $\beta = 1 + 4\frac{b-m}{b-a}$).
2. Evaluates stealth compromise vs. defender detection along candidate attack chains.
3. Combines intrusion dwell time with physical exfiltration transfer duration $T_{\text{exfil}}$ from the Physics Engine.
4. Produces empirical $P(\text{Breach})$ with 95% Wilson score confidence intervals, P10/P50/P90 Time-to-Weight-Exfiltration (TTWE), breach-time histograms, and marginal edge chokepoint sensitivity ($\Delta P(\text{Breach})$ when each edge is cut).

### 3.4 Exfiltration Bandwidth Physics
For a frontier model with $N$ parameters at $b$ bits/parameter (e.g., 2T parameters in FP8 = $2 \times 10^{12}$ bytes $\approx 1.819\text{ TiB}$ after metadata/overhead and compressibility factor $\gamma \in [0.85, 1.0]$ — neural weights have high Shannon entropy and compress poorly):
$$\text{Payload}_{\text{bits}} = 8 \cdot N \cdot \frac{b}{8} \cdot \gamma \cdot (1 + \epsilon_{\text{meta}})$$
For covert channel $j$ with effective throughput $B_j$ (Mbps) and stealth duty cycle $\delta_j \in (0, 1]$ required to stay beneath egress anomaly sigma threshold:
$$T_{\min}(j) = \frac{\text{Payload}_{\text{bits}}}{B_j \cdot 10^6 \cdot 3600} \text{ hours}, \quad T_{\text{stealth}}(j) = \frac{T_{\min}(j)}{\delta_j}$$
Any LLM claim asserting weight exfiltration faster than $T_{\min}(j)$ is **mathematically refuted** by Gate 4.

### 3.5 Stackelberg / Pareto Optimal SL5 Control Allocation
Given CISO budget $B_{\max}$ (USD) and maximum allowable training throughput overhead $O_{\max}$ (%), the optimizer evaluates valid control portfolios $S \subseteq C$ satisfying:
$$\sum_{c \in S} \text{cost}(c) \le B_{\max}, \qquad \sum_{c \in S} \text{overhead}(c) \le O_{\max}$$
Using exact subset enumeration (feasible for $|C| \le 16$, $2^{14} = 16{,}384$ states with fast analytical pruning + Monte Carlo verification of the Pareto frontier), it guarantees the **globally optimal** SL5 defense portfolio rather than a greedy heuristic!

### 3.6 The 6-Gate Proof-Carrying Claim Verifier
Every atomic claim emitted by either the local neuro-symbolic engine or a BYOK LLM passes through six independent deterministic gates:
1. **`G1_SOURCE_INTEGRITY`**: Validates every cited ID (`AML.T*`, `T1*`, `CVE-*`, `CISA-KEV-*`, `RAND-SL*`) exists in the SHA-256 verified intelligence manifest and checks lexical/token entailment against upstream source text.
2. **`G2_TAXONOMY_ALIGNMENT`**: Verifies every cited MITRE ATT&CK / ATLAS technique maps legitimately to the target datacenter layer (`L0`–`L4`).
3. **`G3_TOPOLOGY_REACHABILITY`**: Confirms claimed lateral movement (`sourceNodeId -> targetNodeId`) exists as a valid direct edge or bounded reachable path in the active AI datacenter twin.
4. **`G4_EXFIL_PHYSICS`**: Verifies claimed exfiltration volume, channel, and duration satisfy $T_{\text{claimed}} \ge 0.9 \cdot T_{\min}(\text{size}, \text{channel})$.
5. **`G5_PROBABILITY_CALIBRATION`**: Audits claimed breach/step probabilities against OC-tier empirical bounds and enforces Kolmogorov monotonicity across chained hops ($P(\text{path}) \le \min_i P(e_i)$).
6. **`G6_CRYPTOGRAPHIC_RECEIPT`**: Hashes the canonicalized claim + evidence digests + gate verdicts with SHA-256 into a binary Merkle Tree, generating an offline-verifiable `merkleRoot` and per-claim inclusion proof.

---

## 4. Directory Layout

```
├── ARCHITECTURE.md            # This technical specification
├── TECHNICAL_REPORT.md        # Apart Research publication-style paper, 95% Bootstrap CIs & failure analysis
├── README.md                  # Quickstart, judge demo walkthrough, and system overview
├── data/
│   └── verified-intel/        # Real SHA-256 hashed MITRE ATLAS, ATT&CK, CISA KEV & CVE snapshots
├── scripts/
│   ├── sync-intel.ts          # Live HTTPS ingestion & SHA-256 manifest generator
│   ├── run-benchmark.ts       # CLI runner for non-circular 24-scenario ablation + live BYOK LLM mode
│   └── verify-receipt.ts      # Independent CLI SHA-256 Merkle & tamper verifier (exit 0 / exit 1)
├── src/
│   ├── shared/types.ts        # Strict shared TypeScript domain types
│   ├── storage/db.ts          # Native node:sqlite WAL persistence (dossiers, signed reviews, custom twins, runs)
│   ├── intel/corpus.ts        # Real intel loader, SHA-256 verifier, live sync & Okapi BM25 search
│   ├── engine/
│   │   ├── topology.ts        # 3 built-in AI DC Digital Twins (L0–L4) + 12 RAND SL4/SL5 controls
│   │   ├── topologyImport.ts  # Strict JSON/YAML custom datacenter topology validator & air-gap importer
│   │   ├── physics.ts         # 8-channel covert/overt weight exfiltration physics calculator
│   │   ├── probabilistic.ts   # Bayesian attack graph, Yen's K-shortest, seeded 10K Monte Carlo
│   │   └── optimizer.ts       # Exact subset-enumeration Pareto SL5 control optimizer
│   ├── verifier/
│   │   ├── crypto.ts          # Canonical JSON SHA-256 & Merkle tree proof generator/verifier
│   │   └── claimVerifier.ts   # 6-Gate Proof-Carrying Claim Verifier & full dossier/review integrity checker
│   ├── llm/pipeline.ts        # Deterministic Neuro-Symbolic + BYOK (OpenAI/Anthropic/Gemini)
│   ├── benchmark/
│   │   ├── oracle.ts          # Independent non-circular ground-truth oracle & 1,000x Bootstrap 95% CI
│   │   ├── scenarios.ts       # 24 ground-truth scenarios (13 valid + 10 adversarial labeled audit claims)
│   │   └── harness.ts         # 4-level ablation (L1 Lexical, L2 BM25 RAG, L3 AEGIS 6-Gate, L4 Live BYOK)
│   ├── server/
│   │   ├── index.ts           # Hono REST API (dossiers, analyst sign-offs, topology import, live sync, benchmark)
│   │   └── exporter.ts        # Signed JSON, Markdown, SARIF 2.1.0 & STIX 2.1 Bundle (with Opinions) exporter
│   └── client/                # React 19 + Tailwind v4 Tactical Operations UI (7 interactive views + Topology Studio)
└── tests/                     # 66 Vitest unit, verifier, SQLite WAL, YAML import, oracle & API tests
```
