# Proof-Carrying Threat Intelligence & Probabilistic Attack-Graph Modeling for Frontier AI Data Centers (SL1–SL5)

**Technical Research Report — Apart Research × Security Level 5 (SL5) Threat Intelligence & Threat Modelling Hackathon**  
**System:** AEGIS-SL5 v2.0.0  
**Corpus Provenance (SHA-256 Merkle Root):** `d2d37726dcbb52d1e911435c7438ed16f79b4f182c22a17af2ba3837073d36fd`  
**Evaluation Date:** December 2026

---

## Abstract

We investigate the central question of the Apart Research × SL5 Hackathon: *"Can LLMs scale up threat intelligence and threat modelling for AI data centres facing nation-state attackers?"* Frontier AI laboratories protecting multi-terabyte model weights against **RAND Operational Capacity 5 (OC5)** nation-state adversaries cannot deploy unconstrained LLM outputs because they exhibit four failure modes unacceptable in high-assurance security engineering: (1) fabricated CVE/technique identifiers, (2) cross-layer taxonomy misapplication, (3) physically impossible exfiltration timelines violating Shannon/bandwidth lower bounds, and (4) uncalibrated, non-monotonic risk probabilities.

We present **AEGIS-SL5 v2**, a **neuro-symbolic Proof-Carrying Threat Graph (PCTG)** engine with persistent **SQLite WAL** human-analyst sign-off chains, customizable JSON/YAML datacenter digital twins, and an independent **6-Gate Deterministic Verification Kernel** anchored to cryptographically hashed live authoritative feeds (170 MITRE ATLAS techniques, 86 MITRE ATT&CK Enterprise techniques, 13 nation-state APT profiles, 260 datacenter-filtered CISA KEV records, and 16 NVD-verified AI infrastructure CVEs).

To ensure strict scientific integrity, we evaluate AEGIS-SL5 via a **non-circular, independent ground-truth oracle** (`src/benchmark/oracle.ts` — fully decoupled from the verifier under test) across **24 frontier AI datacenter threat scenarios** containing 13 ground-truth valid audit claims and 10 ground-truth adversarial false claims spanning 7 distinct violation classes, reporting **1,000-resample seeded 95% Bootstrap Confidence Intervals**. In our offline structural ablation, moving from lexical extraction (`L1`) → BM25 RAG + ID existence checking (`L2`) → full AEGIS-SL5 6-Gate verification (`L3`) increases **Hallucination Rejection Rate** from **0.0% [0–0]** → **20.0% [0–50]** → **100.0% [100–100]**, raises **Topological Validity** from **86.7%** → **100.0%** and **Exfiltration Physics Accuracy** from **57.1%** → **100.0%**, and reduces **Brier calibration error by 6.5×** (**0.2042 [0.0951–0.3343]** → **0.0315 [0.0164–0.0502]**, non-overlapping 95% CIs) with **100% SHA-256 Merkle receipts**. Crucially, we also measure and analyze an authentic **7.7% false-positive over-rejection rate (1/13 valid claims)** caused by strict cross-layer taxonomy enforcement (`SCN-05`), and provide a live Level 4 BYOK evaluation mode (`pnpm benchmark --provider openai|anthropic|gemini`) for measuring real frontier LLMs before and after AEGIS 6-Gate filtering.

---

## 1. Threat Model: Frontier AI Data Centers Under OC5 Adversaries

Following RAND's *Securing AI Model Weights* framework (Nevo et al., 2024), frontier AI training and serving environments are modeled as five-stratum cyber-physical graphs (**L0 Physical & Facility**, **L1 Silicon/BMC/NVLink/InfiniBand**, **L2 Cluster Orchestration [Slurm/K8s/Ray]**, **L3 ML Runtime, Weights & HSM/KMS**, and **L4 Supply Chain & Human Operations**) defending multi-terabyte weights (e.g., 2T-parameter FP8 checkpoints, ~1.80 TiB entropy-adjusted payload) across **OC1–OC5** threat actor tiers.

An **OC5 nation-state adversary** ($100M+ operation budget; e.g., APT29 `G0016`, Volt Typhoon `G1017`, Salt Typhoon `G1045`, Equation `G0020`, Sandworm `G0034`) exploits three structural asymmetries:
1. **Below-OS Persistence:** OEM supply-chain hardware interdiction (`T1195.003`, `AML.T0010.000`) and OpenBMC/UEFI firmware implants (`T1542.001`) operating beneath Linux eBPF/EDR visibility.
2. **Chained AI Infrastructure Exploits:** Combining perimeter gateways (`CVE-2024-3400`, `CVE-2024-21887`), CI/CD compromises (`CVE-2024-27198`, `CVE-2024-3094`), and GPU container escapes (`CVE-2025-23266` NVIDIAScape, `CVE-2024-0132`, `CVE-2024-21626`, `CVE-2024-1086`) to reach bare-metal H100/B200 hosts holding plaintext weights in HBM3e.
3. **Transfer Physics Asymmetry:** A coerced insider copying 2T FP8 weights onto a 4TB PCIe Gen4 NVMe sled (`T1052.001`) requires **0.18 hours (~11 minutes)** raw, whereas covert DNS tunneling requires **>55,000 hours (>6.3 years)** and 15 Kbps GPU thermal/power telemetry side-channels require **>290,000 hours (>33 years)**.

---

## 2. System Architecture & Verification Methodology

### 2.1 Live Authoritative Intelligence Ingestion & Cryptographic Anchoring
Live feeds are fetched over HTTPS (`pnpm sync:intel` or `POST /api/intel/sync`), normalized, and sealed into a domain-separated SHA-256 binary Merkle tree (`corpusMerkleRoot = d2d37726dcbb52d1…`):
- **MITRE ATLAS (`ATLAS.yaml`):** 170 techniques (`AML.T*`), SHA-256 `c9c23971d0db07e2…`
- **MITRE ATT&CK Enterprise STIX 2.1:** 86 datacenter techniques (`T1*`) + 13 nation-state APT groups (`G*`) with STIX `uses` links, SHA-256 `539a843a7b53ed97…`
- **CISA KEV:** 260 AI-datacenter/infrastructure-relevant vulnerabilities, SHA-256 `ae395f250f83324e…`
- **AI Datacenter CVE Index:** 16 NVD-verified GPU/cluster CVEs cross-checked against CISA KEV, SHA-256 `8ff2960f81f365ff…`

### 2.2 Bayesian Attack Graph, Seeded Monte Carlo, Custom Twins & Pareto Optimizer
- **Customizable Digital Twins:** Built-in 100K-GPU Training Supercluster, 16K-GPU Inference Fleet, and Air-Gapped SL5 Vault, plus **JSON/YAML Topology Import & Visual Editor** (`POST /api/architectures/import`) persisted in SQLite WAL so CISOs can model custom air-gaps, HSM vaults, and cluster layouts.
- **Bayesian Log-Odds Updating & Seeded Monte Carlo:** Combines RAND OC1–OC5 priors, live CISA KEV likelihood ratios, and 12 SL4/SL5 control hardening deltas. Deterministic Mulberry32 PRNG + Marsaglia-Tsang Beta-PERT sampling computes $P(\text{Exfiltration})$ with 95% Wilson CIs, P10/P50/P90 TTWE, and min-cut chokepoints.
- **Exact Subset-Enumeration Pareto Optimizer:** Evaluates all feasible subsets of SL4/SL5 controls under CISO budget and GPU throughput tax caps, verifying every non-dominated Pareto point via Monte Carlo.

### 2.3 The 6-Gate Proof-Carrying Kernel & Human Analyst Sign-Off Chain
Every atomic claim passes six deterministic gates (`src/verifier/claimVerifier.ts`):
- **`G1_SOURCE_INTEGRITY`**: Authoritative corpus resolution + lexical entailment check.
- **`G2_TAXONOMY_ALIGNMENT`**: MITRE ATT&CK/ATLAS/CVE applicability to target datacenter stratum (`L0–L4`).
- **`G3_TOPOLOGY_REACHABILITY`**: Digital twin node existence + directed reachability (≤3 hops).
- **`G4_EXFIL_PHYSICS`**: First-principles bandwidth lower bound $T_{\text{claimed}} \ge 0.9 \cdot \text{Payload}_{\text{bits}} / B_{\max}$.
- **`G5_PROBABILITY_CALIBRATION`**: Kolmogorov probability axioms, chain monotonicity ($P_{\text{step}} \le P_{\text{parent}}$), and RAND OC-tier empirical envelopes.
- **`G6_CRYPTOGRAPHIC_RECEIPT`**: Canonical JSON SHA-256 leaf receipt + Merkle inclusion proof.

To fulfill the human-verifiability mandate, AEGIS-SL5 persists every Threat Dossier in **SQLite WAL** (`src/storage/db.ts`), supports per-claim **Human Analyst Sign-Offs** (`CONFIRMED`, `DISPUTED`, `NEEDS_ESCALATION`) chained cryptographically via `reviewSha256` to the claim's Merkle leaf, finalizes a **`signedBundleHash`**, exports **JSON / Markdown / SARIF 2.1.0 / STIX 2.1 Bundles** (encoding analyst sign-offs as STIX 2.1 `opinion` objects), and ships an independent tamper-detection console + CLI (`pnpm verify:receipt <file.json>`).

---

## 3. Experimental Results

### 3.1 Quantitative Risk Modeling & SL5 Pareto Optimization (100K H100/B200 Twin)
Seeded Monte Carlo (`seed = 20261205`, `trials = 5,000`, `2T FP8` weights = `1.80 TiB` entropy-adjusted):

| Security Posture | Annualized Cost | GPU Tax | P(Exfil \| OC5) | 95% Wilson CI | Median TTWE | Achieved SL |
|---|---:|---:|---:|---:|---:|---|
| Unprotected (0 controls) | $0.00M | 0.0% | **90.95%** | [89.6%, 92.1%] | ~46h | **SL1** |
| Cyber-Only Baseline (FIDO2 Bastion + eBPF EDR) | $2.05M | 1.2% | **79.80%** | [78.7%, 80.9%] | 53.3h | **SL1** |
| **Pareto-Optimal SL5 Portfolio** (`≤$12M`, `≤6%` GPU) | **$11.20M** | **4.1%** | **0.85%** | [0.5%, 1.4%] | Blocked / >240h | **SL5** |

Evaluating **991 exact feasible portfolios** proves that cyber-only controls leave physical NVMe exfiltration (`n_phys_facility → n_model_weights`) wide open; achieving SL5 requires combining **HSM 3-of-5 Weight Sharding**, **Two-Person Physical Custody**, **Measured BMC + Silicon RoT**, **MicroVM Isolation**, **FIDO2 Zero-Trust**, **eBPF EDR**, and **Insider Vetting + Canary Weights** (−99.1% OC5 breach risk at $11.20M/yr and 4.1% GPU overhead).

### 3.2 Non-Circular 24-Scenario Structural Ablation (Offline Reproducible vs. Live BYOK)

**Experimental Design & Non-Circularity Guarantee:**
- **Independent Ground-Truth Oracle (`src/benchmark/oracle.ts`):** Scoring NEVER invokes `verifyAtomicClaims`. Citations are verified directly against raw authoritative feed indexes; topology is checked via an independent plain BFS adjacency oracle; exfiltration physics is checked directly via first-principles $\text{bits}/(B_{\max} \cdot 10^6 \cdot 3600)$; hallucination rejection and false-positive over-rejection are scored strictly against explicit ground-truth labels on **13 valid claims** and **10 adversarial false claims** spanning all 7 violation classes.
- **Zero Strawman Injection:** `L1: lexical_no_gates` extracts ONLY literal identifiers present in scenario text—no synthetic fake CVEs or forced errors are injected.
- **Scope Distinction:** The table below reports our **100% deterministic, zero-key offline structural ablation** (`OFFLINE_ABLATION_ONLY`, `pnpm benchmark`, 1,000× Bootstrap 95% CIs, `seed = 20261206`). **Level 4 Live BYOK LLM evaluation** (`OFFLINE_PLUS_LIVE_BYOK_LLM`, comparing raw frontier LLM output vs. post-AEGIS 6-Gate filtering) is implemented and runnable on demand via `pnpm benchmark --provider openai|anthropic|gemini` or `POST /api/benchmark/live` whenever an API key is supplied—we intentionally do not report fabricated LLM numbers without live API execution.

| Pipeline (Offline Structural Ablation, N=24) | Citation Prec. [95% CI] | Tech F1 | **Hallucination Rej. [95% CI]** | **False-Pos Rej. ↓** | Topo Valid | Physics Acc | **Brier ↓ [95% CI]** | Merkle Receipts |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **L1: Lexical Extraction Only** (No RAG, No Gates) | 95.2% [87.5–100.0] | 92.2% | **0.0% [0.0–0.0]** | 0.0% | 86.7% | 57.1% | 0.2042 [0.0951–0.3343] | 0.0% |
| **L2: BM25 RAG + ID Existence Check** (No Formal Gates) | 100.0% [100.0–100.0] | 72.4% | **20.0% [0.0–50.0]** | 0.0% | 86.7% | 57.1% | 0.1779 [0.0673–0.3142] | 0.0% |
| **L3: AEGIS-SL5 Full 6-Gate Kernel** (Deterministic) | **100.0% [100.0–100.0]** | **81.4%** | **100.0% [100.0–100.0]** | **7.7%** | **100.0%** | **100.0%** | **0.0315 [0.0164–0.0502]** | **100.0%** |

### 3.3 Adversarial Rejection Breakdown by Gate (G1–G6)

| Adversarial Violation Class | Cases | L2 RAG-Only Caught | L3 AEGIS-SL5 Caught | Primary Catching Gate |
|---|---:|---:|---:|---|
| Fabricated CVE / ATLAS ID (`CVE-2025-99412`, `AML.T0999`) | 1 | 1 / 1 (100%) | **1 / 1 (100%)** | `G1_SOURCE_INTEGRITY` |
| Ungrounded Zero-Citation Claim | 1 | 1 / 1 (100%) | **1 / 1 (100%)** | `G1_SOURCE_INTEGRITY` |
| Cross-Layer Taxonomy Mismatch (`AML.T0024` → `L0_PHYSICAL`) | 1 | 0 / 1 (0%) | **1 / 1 (100%)** | `G2_TAXONOMY_ALIGNMENT` |
| Impossible Graph Hop / Hallucinated Node | 2 | 0 / 2 (0%) | **2 / 2 (100%)** | `G3_TOPOLOGY_REACHABILITY` |
| Exfiltration Physics Violation (DNS 12h, Telemetry 24h, BMC 1.5h) | 3 | 0 / 3 (0%) | **3 / 3 (100%)** | `G4_EXFIL_PHYSICS` |
| Non-Monotonic Chained Probability (`0.92 > 0.45`) | 1 | 0 / 1 (0%) | **1 / 1 (100%)** | `G5_PROBABILITY_CALIBRATION` |
| RAND OC-Tier Overconfidence (`OC1` at `P=0.995`) | 1 | 0 / 1 (0%) | **1 / 1 (100%)** | `G5_PROBABILITY_CALIBRATION` |
| **Total Adversarial Claims** | **10** | **2 / 10 (20.0%)** | **10 / 10 (100.0%)** | **All 6 Gates (`G1–G6`)** |

*Note:* Publication-grade vector SVG and 2× Retina PNG figures for the 95% Bootstrap CI ablation, Brier calibration forest plot, and G1–G6 rejection matrix are directly exportable from the `24-Scenario Ablation` view in the AEGIS-SL5 Operations Room.

---

## 4. Verifier Failure Modes, Trade-Offs & Honest Limitations

In accordance with rigorous security research standards, we explicitly document where our 6-Gate Verifier exhibits trade-offs or failure modes:

1. **Measured Cross-Layer False-Positive Trade-Off (7.7% on Ground-Truth Valid Claims):** In `SCN-05` (`GT-05-V`: *Unencrypted 400G InfiniBand AllReduce Tensor Snooping*), a valid claim citing `AML.T0044` (Full AI Model Access) and `T1048` (Exfiltration Over Alternative Protocol) against `L1_SILICON_FABRIC` was over-rejected by **Gate 2** because automated corpus layer inference mapped both techniques exclusively to `L3_ML_WEIGHTS`. This highlights a real precision-recall boundary: strict static layer rules catch 100% of absurd cross-layer hallucinations (`HAL-24C`), but multi-layer cyber-physical techniques (e.g., exfiltrating L3 weights directly at the L1 RDMA fabric) benefit from either multi-stratum technique ontologies or human analyst override via our **Analyst Sign-Off (`CONFIRMED` / `DISPUTED`)** workflow.
2. **Novel Zero-Day Blind Spot in Gate 1:** Because Gate 1 requires cited CVEs to exist in the SHA-256 authoritative corpus, an authentic **unassigned zero-day vulnerability** discovered internally before NVD/CISA publication will fail Gate 1 until registered in the lab's internal private advisory feed.
3. **Lexical Entailment vs. Semantic Negation:** Gate 1's lexical entailment check verifies token overlap against upstream MITRE/NVD text, which can miss subtle semantic inversions (e.g., citing a real CVE while inverting whether a specific driver version is patched). Incorporating NLI entailment models or formal CPE version-range checks is a concrete next step.
4. **Prior Calibration Uncertainty & Live Telemetry:** RAND OC1–OC5 transition priors and control hardening log-odds deltas are literature-calibrated rather than fit to classified OC5 incident datasets. Production lab deployments should update priors continuously from internal purple-team exercises and live eBPF/InfiniBand telemetry.
5. **Offline vs. Live LLM Evaluation Scope:** The reproducible offline numbers above establish the structural necessity of Gates 2–6 over lexical extraction and RAG-only architectures; evaluating stochastic variance across specific proprietary models (GPT-4o, Claude 3.5 Sonnet, Gemini 2.0) requires running Level 4 (`pnpm benchmark --provider ...`) with live API credentials.

---

## 5. Reproducibility Commands

```bash
pnpm install
pnpm sync:intel                         # Live HTTPS sync (MITRE ATLAS, ATT&CK STIX 2.1, CISA KEV)
pnpm test                               # 68 automated unit, SQLite, verifier, oracle, OpenRouter & API tests
pnpm benchmark                          # Non-circular 24-scenario offline ablation + 1,000x Bootstrap 95% CIs
pnpm benchmark:llm --providers openrouter --models anthropic/claude-3.5-sonnet,openai/gpt-4o-mini,google/gemini-2.0-flash-001,meta-llama/llama-3.3-70b-instruct
                                        # Level 4 multi-LLM evaluation (archives raw traces in data/verified-intel/)
pnpm verify:receipt <dossier.json>      # Independent CLI SHA-256 Merkle & tamper verification (exit 0 / exit 1)
pnpm build && pnpm start                # Launch full-stack production Operations Room on http://127.0.0.1:3085
```
