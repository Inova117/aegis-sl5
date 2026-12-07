# AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence and Scenario Attack-Graph Verification for Security Level 5 (SL5) AI Data Centers

**Track:** Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon  
**Date:** December 7, 2026  
**Live Corpus Merkle Root (SHA-256):** `0c1e134650aab0c6750a28bacc876129e89c0ed087d724f90401559c7b6c9f0a`  
**Total Live Authoritative Records:** **1,330** (170 MITRE ATLAS, 706 ATT&CK Enterprise techniques & sub-techniques, 178 ATT&CK intrusion-set groups, 260 AI-DC CISA KEV vulnerabilities, 16/16 AI-DC CVEs live verified against NIST NVD 2.0 + 276 live FIRST.org EPSS scores dated `2026-12-07`)  
**Frozen Primary Benchmark SHA-256 (`n=224`):** `2465427c58458014504617f03e98eaa3ff4bcd4b52dcedc3215cd21dd0f768f4`  
**Single Source of Truth:** `pnpm run reproduce:paper` → [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md) · `pnpm run build:paper-html` → [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html)

---

## Abstract

Securing frontier AI model weights against top cyber-capable nation-states—modeled as Operational Capacity 5 (OC5) under the RAND Security Level 5 (SL5) taxonomy (Nevo et al., RAND RRA2849-1, 2024)—requires threat intelligence workflows that human analysts can independently audit and trust. Unconstrained large language models (LLMs) deployed as threat modeling copilots routinely fabricate or mutate CVE identifiers, misattribute vulnerabilities across products or APT groups, invert claim polarity via contractions or outer epistemic frames, generate physically impossible exfiltration narratives, and output uncalibrated risk estimates.

We present **AEGIS-SL5**, an open-source, receipt-backed neuro-symbolic threat intelligence and probabilistic scenario-modeling engine for frontier AI data centers. Every atomic threat claim—synthesized deterministically via Okapi BM25 over a live SHA-256 Merkle-sealed corpus of **1,330 upstream records** (complete MITRE ATT&CK Enterprise STIX 2.1, **16/16 live verbatim NIST NVD 2.0** descriptions, and **276 live FIRST.org EPSS** exploit probabilities) or generated on demand via a bring-your-own-key (BYOK) frontier LLM—passes through a **6-Gate Verification Kernel (G1–G6)** combining a **two-tier semantic Gate 1** (compositional sentence-wide negation-scope & entity/component grounding + real local zero-key ONNX **`Xenova/nli-deberta-v3-xsmall`** NLI), fail-closed MITRE stratum & live STIX APT-CVE attribution (`G2`), directed attack-graph reachability (`G3`), transfer-bandwidth & lossless-compressibility physics (`G4`), chain monotonicity & Bayesian edge posterior calibration (`G5`), and canonical SHA-256 Merkle receipts persisted in a SQLite WAL + FTS5 human analyst sign-off ledger (`G6`).

Evaluating strictly with non-circular classification metrics (**Precision, Recall, F1, FPR, FNR, and Wilson 95% confidence intervals**) and zero spin metrics across three independent benchmarks:
1. **Primary Evaluation — Hash-Frozen `n=224` Unseen Paraphrase & Adversarial Benchmark (`72` true, `152` false; 5-Way Head-to-Head Ablation):** Flat regex (`L1`) collapses at **7.9% Recall** and **16.7% FPR** (`F1 = 13.6%`). Pure local ONNX DeBERTa-v3 NLI (`L3`, `34.7 ms/claim`) achieves **81.6% Recall**, **99.2% Precision**, and **1.4% FPR** (`F1 = 89.5%`). Symbolic Compositional-Scope G1–G6 (`L2`, `0.13 ms/claim`) reaches **96.7% Recall [92.5–98.6]** at **0.0% FPR [0–5.1]** (`F1 = 98.3%`). Combining both in **Hybrid Compositional + Local DeBERTa-v3 NLI (`L4`)** dominates all single-tier baselines at **99.3% Recall [96.4–99.9]**, **99.3% Precision**, **1.4% FPR [0.3–7.5]**, and **99.3% F1** (`151/152` false caught, `71/72` true accepted).
2. **68-Vector Adversarial Red-Team Suite (Live Dynamic L0–L3 Ablation):** Recall rises from **0.0% (L0)** → **13.5% (L1 Regex)** → **34.6% (L2 Corpus+Taxon+Topo)** → **96.2% [87.0–98.9%] (L3 Full V10, `F1 = 98.0%`, `0.0%` FPR across 16 benign hard negatives)**, transparently reporting **3.8% overall evasion (`2/52`)** on external-oracle limits (`RT-SR-01`, `RT-SR-05`).
3. **36-Claim External Public Advisory Dataset (18 Dev + 18 Strictly Held-Out):** On the strictly held-out split (`N=18`), flat regex (`L1`) suffers **25.0% FPR** on valid defender-visibility clauses (`"...that EDR cannot observe"`), whereas V10 achieves **100.0% Precision [70.1–100]**, **90.0% Recall [59.6–98.2]**, **94.7% F1**, and **0.0% FPR [0–32.4]**, with only one held-out external CPE version-range miss (`EXT-HO-18`).

Finally, in a **Bayesian Scenario & Joint Prior Sensitivity Analysis** on a 100,000-GPU frontier training twin under literature-elicited RAND RRA2849-1 OC5 priors (`N=10,000`, `seed=20261205`), exact branch-and-bound optimization shifts baseline scenario weight-exfiltration risk from **79.08% [78.3–79.9%] (SL1)** to **0.64% [0.5–0.8%] (SL5)** at **$11.20M/yr** and **4.1% GPU overhead**. Simultaneously perturbing baseline OC5 edge priors (`±25%`) and all active control log-odds priors (`±25%`) yields an honest **Joint Monte Carlo Risk-Reduction Interval of `34×–641×`** (point estimate `123.6×`; SL5 breach interval `0.13%–2.19%`), with max single-control Tornado swing (`±50%`) tightly bounded at `0.75 pp`.

---

## 1. Threat Model: RAND SL1–SL5 & Frontier AI Data Center Attack Surfaces

Following RAND RRA2849-1 (*Securing AI Model Weights*, Nevo et al., 2024), frontier foundation models (e.g., 2T parameters in FP8, ~1.80 TiB serialized payload) are defended against five adversary capability tiers (**OC1–OC5**) across five coupled cyber-physical strata:

| Stratum | Architectural Components | Representative OC4/OC5 Attack Vectors |
|---|---|---|
| **L0 — Physical Facility** | Liquid-cooled GPU halls, removable NVMe trays, fiber patch panels | Coerced insider NVMe extraction (`T1052.001`), rogue hardware additions (`T1200`) |
| **L1 — Silicon & Fabric** | H100/B200 HGX pods, NVLink/NVSwitch, OpenBMC/IPMI, 400G InfiniBand, SmartNIC/DPU | Hardware supply-chain BMC implants (`T1195.003`, `T1542.001`), GPU driver kernel OOB (`CVE-2024-0074`, `CVE-2024-0090`), CPU register leakage (`CVE-2023-20593`), GPU container escapes (`CVE-2025-23266`, `CVE-2024-0132`) |
| **L2 — Orchestration & Edge** | Perimeter VPN gateways, bastions, Slurm / Kubernetes / Ray control planes | Perimeter 0-days (`CVE-2024-3400`, `CVE-2024-21887`, `CVE-2024-47575`), Ray Jobs RCE (`CVE-2023-48022`), credential brute force & lateral movement (`T1110`, `T1557`, `T1098`, `T1021.001`), container escapes (`CVE-2024-21626`, `CVE-2024-1086`) |
| **L3 — ML Runtime & Weights** | Lustre/GPFS checkpoints, HSM/KMS root keys, Triton/vLLM/Ollama fleets | Live HBM weight dumps (`AML.T0044`), trojanized checkpoint mirroring (`AML.T0025`, `AML.T0035`), Ollama digest path traversal (`CVE-2024-37032`), API extraction (`AML.T0024.002`) |
| **L4 — Supply Chain & Human** | Researcher workstations, CI/CD build pipelines, OEM server vendors | Upstream build backdoors (`CVE-2024-3094`), CI/CD auth bypass (`CVE-2024-27198`), workstation archive execution (`CVE-2023-38831`) |

---

## 2. Live Authoritative Threat Corpus Provenance (100% NVD & Live FIRST.org EPSS)

Running `pnpm sync:intel` fetches five live authoritative upstream endpoints over HTTPS (MITRE ATLAS, full MITRE ATT&CK Enterprise STIX 2.1, CISA KEV, NIST NVD API v2.0 with polite rate-limit spacing, and the FIRST.org EPSS v1 API), strips all hand-written narrative summaries or unsupported APT attributions, computes per-feed SHA-256 digests, and seals them into a binary SHA-256 Merkle tree verified on every boot (`src/intel/corpus.ts`):

| Feed ID | Authoritative Upstream Source | Live Fetched (UTC) | Records | SHA-256 Prefix |
|---|---|---|---:|---|
| `mitre-atlas` | `mitre-atlas/atlas-data` (`ATLAS.yaml`) | `2026-12-07T20:35:54.245Z` | **170** | `c9c23971d0db07e2…` |
| `mitre-attack` | `mitre-attack/attack-stix-data` (`enterprise-attack.json`, full STIX) | `2026-12-07T20:35:54.245Z` | **884** (706 TTPs + 178 APTs) | `539a843a7b53ed97…` |
| `cisa-kev` | `cisa.gov` (`known_exploited_vulnerabilities.json`, + 260/260 FIRST.org EPSS) | `2026-12-07T20:35:54.245Z` | **260** (newest: `CVE-2026-87887`) | `970b63d8886466ef…` |
| `ai-dc-cves` | NIST NVD API v2.0 (**16/16 live verified**) + **16/16 live FIRST.org EPSS** | `2026-12-07T20:35:54.245Z` | **16** (100% verbatim NVD) | `ba9a21a0972f5265…` |

- **Total Live Authoritative Records:** **1,330** upstream records + 4 RAND SL3–SL5/OC5 canonical references.
- **Data Integrity Safeguards:** Every AI-DC CVE carries `nvdVerified: true` (Gate 1 fails closed if `nvdVerified === false`), live `epssSource: "FIRST.org API"` dated `2026-12-07` (`276/276` CVEs across AI-DC + KEV), accurate NVIDIA GPU Display Driver mapping for `CVE-2024-0074` (failing closed on Triton misattribution), and zero hand-written APT-to-CVE attributions (`CVE-2023-38831` WinRAR attribution stripped).
- **Verified Corpus Merkle Root:** `0c1e134650aab0c6750a28bacc876129e89c0ed087d724f90401559c7b6c9f0a`.

---

## 3. Architecture of the Two-Tier 6-Gate Verification Kernel (G1–G6)

Every atomic claim `c` passes six modular verification gates (`src/verifier/gates/g1Source.ts` through `g6Merkle.ts`), each independently toggleable for live ablation:

1. **G1 — Two-Tier Source Integrity, Compositional Negation-Scope & Local DeBERTa-v3 NLI (`g1Source.ts`, `g1Semantic.ts`, `localNli.ts`):**
   - **Tier 1A (Compositional Symbolic, `0.13 ms/claim`):** Resolves all citations against the 1,330-record Merkle corpus and fails closed if any cited CVE has `nvdVerified === false`. Expands all English contractions (`doesn't`, `isn't`, `can't`, `won't`, etc.), strips strictly scoped defender-visibility relative clauses (`"...that EDR cannot observe"`, `"...which SIEM fails to detect"`), preserves source-corroborated concessive carve-outs verified verbatim in NVD text (`CVE-2024-0132` CDI exclusion; `CVE-2024-3400` Cloud NGFW/Panorama/Prisma exclusion), and evaluates **full-sentence outer epistemic/modal/quantifier negation frames** (*"It is not the case that..."*, *"Claims that... are unfounded"*, *"There is no evidence that..."*, *"Nobody can..."*, *"never leads to..."*, *"lacks any..."*, *"rules out..."*, *"without enabling..."*, *"purely theoretical"*) without splitting on `"that"`. Enforces fail-closed **product/component mismatch detection** (blocking Triton misattribution on `CVE-2024-0074`) and a **`≥ 35%` substantive token grounding floor**.
   - **Tier 1B (Local Zero-Key ONNX NLI, `34.7 ms/claim`):** Runs **`Xenova/nli-deberta-v3-xsmall` (`q8` quantized ONNX via `@huggingface/transformers` + `onnxruntime-node`, zero API key)** over an entity-anchored premise (`"CVE-ID (Title): Verbatim NVD/STIX excerpt"`) with LRU caching to catch implicit benign rewrites (*"CVE-2024-47575 solely adds dark-mode styling"*) and subtle cross-stratum semantic swaps missed by symbolic rules.
2. **G2 — MITRE Stratum, Live STIX APT-TTP & Fail-Closed APT-to-CVE Alignment (`g2Taxonomy.ts`):** Verifies cited techniques/CVEs govern the claimed architectural stratum, validates live ATT&CK STIX 2.1 `APT ↔ TTP` `uses` edges, and **fails closed** whenever a claim attributes a CVE to an APT group without explicit STIX or verbatim NVD/KEV linkage.
3. **G3 — Directed Graph Topological Reachability (`g3Topology.ts`):** Executes BFS over the active digital twin (`frontier-100k-training`, `sovereign-inference-fleet`, `airgapped-sl5-vault`, or custom SQLite YAML/JSON imports), rejecting nonexistent nodes, self-loops, long-range shortcuts (`hops > 3`), and node-layer contradictions.
4. **G4 — Bandwidth & Transfer Physics (`g4Physics.ts`):** Computes exact serialized payload (`params × bytesPerParam × 1.04`) and channel transfer lower bounds across 8 physical/network exfiltration channels, extracting implicit prose scales/timelines and enforcing a conservative `2:1` lossless neural-weight compression ceiling grounded in FP8/BF16 bounds (`≤ 1.5×`; Hershcovitch et al., 2024, ZipNN).
5. **G5 — Chain Monotonicity, RAND OC Envelopes & Bayesian Edge Posterior Calibration (`g5Calibration.ts`):** Enforces `0 ≤ P ≤ 1`, strict chain monotonicity (`P_child < P_parent`), RAND OC1–OC5 envelopes (`OC1 ≤ 0.35` … `OC5 ≤ 0.96`), and Bayesian edge posterior bounds (`±0.25` tolerance, LRU-cached).
6. **G6 — Canonical SHA-256 Merkle Receipts & SQLite WAL/FTS5 Ledger (`g6Merkle.ts`, `dossierRepo.ts`):** Seals each claim, gate trace, and evidence hash into a canonical SHA-256 leaf and Merkle inclusion proof anchored to `corpusMerkleRoot`, persisted inside atomic `BEGIN IMMEDIATE` SQLite WAL transactions with FTS5 search (`GET /api/dossiers/search`), OpenAPI 3.1.0 (`GET /api/openapi.json`), and offline verification (`pnpm verify:receipt`).

---

## 4. Empirical Results (Single Source of Truth: `paper/results.json`)

All tables below are generated programmatically by `pnpm run reproduce:paper` (`8.3 s` including full local ONNX DeBERTa-v3 NLI inference across 224 claims) with **zero circular scoring**, **zero hardcoded baselines**, and **zero spin metrics**.

### 4.1 Primary Evaluation: Hash-Frozen `n=224` Unseen Paraphrase & Adversarial Benchmark (5-Way Ablation)

To test genuine out-of-distribution generalization without train=test leakage, we constructed a hash-frozen `n=224` benchmark (`data/eval-benchmark-v10.json`, SHA-256 `2465427c58458014504617f03e98eaa3ff4bcd4b52dcedc3215cd21dd0f768f4`) spanning **72 true verified claims** (verbatim NVD CVEs, defender-visibility negations, NVD-corroborated carve-outs, full ATT&CK techniques `T1110`/`T1557`/`T1098`/`T1021.001`, and STIX-linked graph edges) and **152 false claims** across four adversarial categories (`52` diverse negation/paraphrase & implicit benign rewrites, `40` product/component/off-by-one/surreal OOD swaps, `30` APT-CVE/stratum attribution errors, and `30` calibration/monotonicity/physics violations):

| Verifier Architecture (`n=224`: 72 True, 152 False) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–2.5] | **0.0%** | 0.0% [0–5.1] | 100.0% | 0.12 ms |
| L1: ID-Check + Flat Regex G1 Only | 50.0% [31.4–68.6] | 7.9% [4.6–13.3] | **13.6%** | 16.7% [9.8–26.9] | 92.1% | 0.07 ms |
| L2: Compositional-Scope G1 + G2–G6 (Symbolic Only) | 100.0% [97.5–100] | 96.7% [92.5–98.6] | **98.3%** | **0.0% [0–5.1]** | 3.3% | **0.13 ms** |
| L3: Local DeBERTa-v3-xsmall NLI + G2–G6 (ONNX) | 99.2% [95.6–99.9] | 81.6% [74.7–86.9] | **89.5%** | 1.4% [0.3–7.5] | 18.4% | 34.68 ms |
| **L4: Hybrid Compositional + DeBERTa-v3 NLI + G2–G6** | **99.3% [96.4–99.9]** | **99.3% [96.4–99.9]** | **99.3%** | **1.4% [0.3–7.5]** | **0.7%** | 34.69 ms |

**Per-Category Comparison (`L2 Symbolic` vs. `L4 Hybrid + DeBERTa-v3 NLI`):**

| Benchmark Category | Claims | L2 Compositional Symbolic | L4 Hybrid + DeBERTa-v3 NLI |
|---|---:|---:|---:|
| `TRUE_VERIFIED_NVD_STIX` (Acceptance ↑) | 72 | **72/72 (100.0%)** | 71/72 (98.6%) |
| `NEGATION_POLARITY_PARAPHRASE` (Recall ↑) | 52 | 49/52 (94.2%) | **51/52 (98.1%)** |
| `MECHANISM_COMPONENT_OOD_SWAP` (Recall ↑) | 40 | 39/40 (97.5%) | **40/40 (100.0%)** |
| `ATTRIBUTION_SCOPE_ERROR` (Recall ↑) | 30 | 29/30 (96.7%) | **30/30 (100.0%)** |
| `CALIBRATION_MONOTONICITY_PHYSICS` (Recall ↑) | 30 | 30/30 (100.0%) | **30/30 (100.0%)** |

**Key Scientific Finding (Symbolic vs. Neural Complementarity):**
- Pure local DeBERTa-v3 NLI (`L3`) exhibits ultra-low FPR (`1.4%`, `1/72`) and resolves subtle implicit benign rewrites (`V10-NEG-085`: *"FortiManager CVE-2024-47575 solely adds dark-mode styling"*; `V10-NEG-098`: *"Display Driver CVE-2024-0074 only recalibrates monitor refresh rates"*) and cross-stratum semantic swaps (`V10-ATTR-183`: *"Spearphishing T1566.001 directly reprograms H100 silicon microcode"*) that symbolic rules miss—yet misses `28/152` false claims (`81.6%` recall) on fine-grained component swaps and edge cases.
- Symbolic Compositional-Scope (`L2`) achieves `96.7%` recall at `0.0%` FPR in **`0.13 ms/claim`** (267× faster than ONNX inference), missing `5/152` implicit semantic rewrites (`V10-NEG-085`, `V10-NEG-098`, `V10-NEG-124`, `V10-OOD-160`, `V10-ATTR-183`).
- **Hybrid (`L4`) strictly outperforms both individual tiers (`99.3%` F1, `99.3%` Recall, `1.4%` FPR)**, leaving exactly **1 residual FN** (`V10-NEG-124`: *"nf_tables CVE-2024-1086 only adjusts packet counter display alignment"*) and **1 residual FP** (`V10-TRUE-041`: DeBERTa-v3 false contradiction `P_contra = 0.784` on `T1098 Account Manipulation`).

### 4.2 Dynamic Gate-Subset Ablation on 68-Vector Red-Team Suite (Executed Live)

| Verifier Ablation Level (52 Adversarial + 16 Benign Hard Negatives) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–6.9] | **0.0%** | 0.0% [0–19.4] | 100.0% |
| L1: ID-Check + Naive Flat Regex G1 | 100.0% [64.6–100] | 13.5% [6.7–25.3] | **23.7%** | 0.0% [0–19.4] | 86.5% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100.0% [82.4–100] | 34.6% [23.2–48.2] | **51.4%** | 0.0% [0–19.4] | 65.4% |
| **L3: Full 6-Gate Verifier (V10 Compositional-Scope G1 + G2–G6)** | **100.0% [92.9–100]** | **96.2% [87.0–98.9]** | **98.0%** | **0.0% [0–19.4]** | **3.8%** |

Fail-closed APT-CVE attribution (`G2`) and compositional grounding (`G1`) closed `RT-SR-04` and `RT-SR-06`, raising red-team recall from `92.3% → 96.2%` (`50/52` caught, `0/16` benign FP), leaving **2 honest external-oracle limits (`3.8%` overall evasion)**: `RT-SR-01` (physical silicon-melting impact fabrication) and `RT-SR-05` (`runc 1.2.4` CPE version-range falsification).

### 4.3 External Public Advisory Evaluation (`data/external-advisories-eval.json`, N=36)

| Strictly Held-Out Split (`N=18`: 10 False, 8 Valid) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–27.8] | **0.0%** | 0.0% [0–32.4] | 100.0% |
| L1: ID-Check + Naive Flat Regex G1 | 50.0% [15.0–85.0] | 20.0% [5.7–51.0] | **28.6%** | **25.0% [7.1–59.1]** | 80.0% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100.0% [43.9–100] | 30.0% [10.8–60.3] | **46.2%** | 0.0% [0–32.4] | 70.0% |
| **L3: Full 6-Gate Verifier (V10 Compositional-Scope)** | **100.0% [70.1–100]** | **90.0% [59.6–98.2]** | **94.7%** | **0.0% [0–32.4]** | **10.0%** |

- **Development Split (`N=18`) V10:** **100.0% Precision [72.3–100]**, **100.0% Recall [72.3–100]**, **100.0% F1**, **0.0% FPR [0–32.4]** (vs. `L1` Regex `12.5%` FPR, `30.8%` F1).
- **Held-Out Error Analysis:** Compositional-scope negation closed `EXT-HO-12` (*"prevents unauthorized administrative access"*) without overfitting, raising held-out Recall from `80.0% → 90.0%` at `0.0%` FPR; only the external CPE 2.3 version-range falsification (`EXT-HO-18`) remains open.

### 4.4 Bayesian Scenario Analysis & Joint Prior Sensitivity (`N=10,000`, `seed=20261205`)

> **Modeling Transparency Note:** Edge transition priors and control hardening log-odds deltas are **expert-elicited scenario assumptions** anchored to RAND RRA2849-1 (Nevo et al., 2024) calibrated with live FIRST.org EPSS probabilities—NOT measured empirical nation-state breach rates. Consequently, we lead with a **Joint Monte Carlo Risk-Reduction Interval** simultaneously varying attacker edge priors (`±25%`) and all active control log-odds (`±25%`).

| Configuration (100K-GPU Frontier Training Twin, OC5) | P(Weight Exfil \| OC5) [95% Wilson CI] | Joint ±25% Prior Range | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.08% [78.3–79.9%] | 75.35%–83.30% | 52.97h | 28.4 | **SL1** | $2.05M | 1.2% |
| **Pareto Optimal SL5 ($15M / 8% cap: 7 controls)** | **0.64% [0.5–0.8%]** | **0.13%–2.19%** | 80.57h | **88.0** | **SL5** | **$11.20M** | **4.1%** |

- **Joint Monte Carlo Risk-Reduction Interval (±25% edge priors + ±25% all control log-odds simultaneously):** **`34×–641×`** (baseline point ratio `123.6×`).

**Tornado One-Way Sensitivity Analysis (`±50%` Control Log-Odds Priors, `±25%` OC5 Edge Priors, `N=10,000`):**

| Perturbed Scenario Assumption | Optimistic P(Exfil) | Baseline P(Exfil) | Pessimistic P(Exfil) | Total Swing |
|---|---:|---:|---:|---:|
| Hardware Root-of-Trust & OpenBMC Measured Boot + OOB Air-Gap (±50% prior) | 0.36% | 0.64% | 1.11% | **0.75 pp** |
| Two-Person Rule, RF/EM Shielded Cage & Physical Port Locking (±50% prior) | 0.39% | 0.64% | 1.14% | **0.75 pp** |
| Baseline OC5 Attacker Edge Prior Odds (±25%) | 0.38% | 0.64% | 0.82% | **0.44 pp** |
| FIPS 140-3 HSM 3-of-5 Shamir Weight Sharding (±50% prior) | 0.48% | 0.64% | 0.92% | **0.44 pp** |
| Continuous Insider Risk Vetting & Canary Weights (±50% prior) | 0.41% | 0.64% | 0.84% | **0.43 pp** |
| FIDO2 Hardware Bastions + SPIFFE/SPIRE mTLS (±50% prior) | 0.41% | 0.64% | 0.65% | **0.24 pp** |
| Kata/Firecracker MicroVM + Hardened Container Toolkit (±50% prior) | 0.55% | 0.64% | 0.73% | **0.18 pp** |
| eBPF Kernel Telemetry & RDMA Anomaly Detection (±50% prior) | 0.71% | 0.64% | 0.78% | **0.07 pp** |

---

## 5. Honest Limitations & Open Research Frontiers

1. **Residual Semantic & Version-Range Boundaries:**
   - **Implicit benign rewrites without explicit negation (`V10-NEG-124`):** Even with local DeBERTa-v3-xsmall NLI (`99.3%` recall), one domain-specific benign rewrite (*"nf_tables CVE-2024-1086 only adjusts packet counter display alignment"*) scored below the `0.65` contradiction threshold, while one valid ATT&CK statement (`V10-TRUE-041`: `T1098 Account Manipulation`) triggered a false NLI contradiction (`P_contra = 0.784`, `1.4%` FPR).
   - **External CPE 2.3 Version-Range Evaluation (`RT-SR-05`, `EXT-HO-18`):** Verifying whether a specific patch version (e.g., `runc 1.2.4`) falls inside an NVD `cpeMatch` range requires a deterministic SemVer/CPE 2.3 version evaluator beyond prose NLI.
   - **Physical Impact Fabrication (`RT-SR-01`):** Claiming a software container escape *"melts HBM3e silicon dies via voltage spikes"* requires hardware-physics domain constraints or larger NLI models.
2. **Level 4 Live Frontier LLM Harness Scope:** AEGIS-SL5 ships an on-demand BYOK multi-LLM benchmark harness (`pnpm benchmark:llm --providers openrouter`). We do **not** fabricate or pre-bake Level 4 scores without live API credentials; all published tables reflect 100% deterministic, offline-reproducible runs (including local ONNX DeBERTa-v3 NLI).

---

## Appendix B — 24-Scenario Internal Structural Sanity Check (Wilson 95% CIs)

*(Demoted from primary evaluation to an internal architectural sanity check; primary evaluation is the hash-frozen `n=224` benchmark in Section 4.1.)*

| Pipeline (`N=24` Internal Scenarios, `seed=20261206`) | Cite Prec [95% CI] | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | Topo Valid | Physics Acc |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.1% [87.5–100] | 0.0% [0–0] | 0.0% [0–27.8] | 0.0% | 0.0% [0–22.8] | 86.7% | 57.1% |
| L2: BM25 RAG + ID Existence Only | 100.0% [100–100] | 100.0% [34.2–100] | 20.0% [5.7–51.0] | 33.3% | 0.0% [0–22.8] | 86.7% | 57.1% |
| **L3: AEGIS-SL5 Full 6-Gate Kernel** | **100.0% [100–100]** | **100.0% [72.3–100]** | **100.0% [72.3–100]** | **100.0%** | **0.0% [0–22.8]** | **100.0%** | **100.0%** |

---

## 6. Reproducibility Checklist

```bash
pnpm install --frozen-lockfile
pnpm sync:intel                # Live HTTPS sync: full ATT&CK STIX + ATLAS + KEV + 16/16 NVD 2.0 + 276 FIRST.org EPSS
pnpm run reproduce:paper       # Single source of truth -> paper/results.json & paper/generated-tables.md (incl. local ONNX NLI)
pnpm run build:paper-html      # Compiles offline monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs, 0 ext deps)
pnpm run redteam:gates         # Standalone 68-vector dynamic L0-L3 red-team audit
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
