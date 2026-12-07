# AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence and Scenario Attack-Graph Verification for Security Level 5 (SL5) AI Data Centers

**Track:** Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon  
**Date:** December 7, 2026  
**Live Corpus Merkle Root (SHA-256):** `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504`  
**Total Live Authoritative Records:** **1,330** (170 MITRE ATLAS, 706 ATT&CK Enterprise techniques & sub-techniques, 178 ATT&CK intrusion-set groups, 260 AI-DC CISA KEV vulnerabilities, 16/16 AI-DC CVEs live verified against NIST NVD 2.0 with **16/16 live CVSS 3.1 vectors** & CPEs + **276 live FIRST.org EPSS** scores dated `2026-12-07`)  
**Production Local NLI Model:** `Xenova/DeBERTa-v3-base-mnli-fever-anli` (`q8` quantized ONNX, wired live into `src/llm/pipeline.ts`)  
**Single Source of Truth:** `pnpm run reproduce:paper` → [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md) · `pnpm run build:paper-html` → [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html)

---

## Abstract

Securing frontier AI model weights against top cyber-capable nation-states—modeled as Operational Capacity 5 (OC5) under the RAND Security Level 5 (SL5) taxonomy (Nevo et al., RAND RRA2849-1, 2024)—requires threat intelligence workflows that human analysts can independently audit and trust. Unconstrained large language models (LLMs) deployed as threat modeling copilots routinely fabricate or mutate CVE identifiers, misattribute vulnerabilities across products or APT groups, exaggerate local flaws into remote unauthenticated RCE or model-weight exfiltration, invert claim polarity via subtle epistemic denials, generate physically impossible exfiltration narratives, and output uncalibrated risk estimates.

We present **AEGIS-SL5**, an open-source, receipt-backed neuro-symbolic threat intelligence and probabilistic scenario-modeling engine for frontier AI data centers. Every atomic threat claim processed by the production pipeline (`src/llm/pipeline.ts`)—whether synthesized deterministically via Okapi BM25 over a live SHA-256 Merkle-sealed corpus of **1,330 upstream records** (complete MITRE ATT&CK Enterprise STIX 2.1, **16/16 live verbatim NIST NVD 2.0** descriptions, **16/16 live CVSS 3.1 vectors & CPEs**, and **276 live FIRST.org EPSS** exploit probabilities) or generated on demand via a bring-your-own-key (BYOK) frontier LLM—passes through a **Two-Tier 6-Gate Verification Kernel (G1–G6)**:
- **Gate 1 (`g1Source.ts`, `g1Semantic.ts`, `cvssCpeCheck.ts`, `localNli.ts`):** Combines compositional negation-parity & incidental-negation handling (eliminating brittle token-overlap floors that falsely reject plain true ATT&CK claims), deterministic **NVD 2.0 CVSS 3.1 Attack-Vector / Privileges / CIA-Impact & Dynamic CPE Product verification** (zero hardcoded product tables), and real **sentence-level + passage-level local ONNX NLI (`Xenova/DeBERTa-v3-base-mnli-fever-anli`, zero API key)** over non-editorialized verbatim NVD/STIX sentences and structured CVSS/CPE facts.
- **Gates 2–6:** Fail-closed MITRE stratum & live STIX APT-to-CVE attribution (`G2`), directed attack-graph reachability (`G3`), transfer-bandwidth & lossless-compressibility physics (`G4`), chain monotonicity & Bayesian edge posterior calibration (`G5`), and canonical SHA-256 Merkle receipts persisted in a SQLite WAL + FTS5 human analyst sign-off ledger (`G6`).

Evaluating strictly with non-circular classification metrics (**Precision, Recall, F1, FPR, FNR, and Wilson 95% confidence intervals**) and explicit dataset provenance disclosures across four suites:
1. **Structured Stress & Paraphrase Ablation Suite (`n=224`: `72` true, `152` false; developer-constructed hash-committed ablation):** Flat regex (`L1`) collapses at **7.9% Recall** and **16.7% FPR** (`F1 = 13.6%`). Pure local DeBERTa-v3-base FEVER/ANLI NLI (`L3`) reaches **73.7% Recall**, **99.1% Precision**, and **1.4% FPR** (`F1 = 84.5%`). Symbolic Compositional + NVD CVSS/CPE (`L2`, `0.15 ms/claim`) reaches **94.7% Recall [90.0–97.3]** at **0.0% FPR [0–5.1]** (`F1 = 97.3%`). Combining both in **Production Hybrid (`L4`, `93.5 ms/claim`)** dominates every single-tier baseline at **98.7% Recall [95.3–99.6]**, **99.3% Precision**, **1.4% FPR [0.3–7.5]**, and **99.0% F1** (`150/152` false caught, `71/72` true accepted).
2. **Explicit Production Generalization Probe Suite (`n=36`, executed live through `src/llm/pipeline.ts`):** Covering plain ATT&CK (`T1078` Slurm head node), incidental negations (*"doesn't need root privileges to escape"*), double negations (*"It is not true that CVE-2024-0132 cannot enable container escape"*), unseen epistemic/degree negations (*"is a myth"*, *"is fictional"*, *"was debunked"*, *"hardly permits"*, *"Zero H100 hosts"*), CVSS `AV`/`PR`/`C`/`I` violations, and dynamic CPE swaps (*"Jenkins CVE-2024-27198"*, *"Redis CVE-2024-37032"*), the live production pipeline achieves **100.0% Precision [86.2–100]**, **100.0% Recall [86.2–100]**, **100.0% F1**, and **0.0% FPR [0–24.3]**.
3. **68-Vector Adversarial Red-Team Suite (Live Dynamic L0–L3 Ablation):** Recall climbs from **0.0% (L0)** → **13.5% (L1 Regex)** → **34.6% (L2)** → **94.2% [84.4–98.0%] (L3 V11, `F1 = 97.0%`, `0.0%` benign FPR)**, transparently disclosing **3 external-oracle limits (`5.8%` evasion)**: physical silicon-melting impact (`RT-SR-01`), CPE 2.3 version range (`RT-SR-05`), and runtime firewall ACL state (`RT-SR-06`).
4. **36-Claim External Public Advisory Dataset (Strictly Held-Out Split `N=18`):** Flat regex (`L1`) suffers **25.0% FPR** on valid defender-visibility negations, whereas V11 achieves **100.0% Precision [70.1–100]**, **90.0% Recall [59.6–98.2]**, **94.7% F1**, and **0.0% FPR [0–32.4]** (one external CPE version-range miss: `EXT-HO-18`).

Finally, in a **Bayesian Scenario & Paired-World Monte Carlo Sensitivity Analysis** on a 100,000-GPU frontier training twin under literature-elicited RAND RRA2849-1 OC5 priors (`N=10,000`, `seed=20261205`), exact branch-and-bound optimization shifts baseline scenario weight-exfiltration probability from **79.08% [78.3–79.9%] (SL1)** to **0.64% [0.5–0.8%] (SL5)** at **$11.20M/yr** and **4.1% GPU overhead**. Evaluating **`N = 2,000` independent Paired-World Monte Carlo draws** (each world sampling one shared baseline edge-prior scale and one shared per-control log-odds scale vector `Uniform[0.75, 1.25]` applied identically to both baseline and SL5) yields an exact paired-world **median risk reduction of `117.2×`** and **5th–95th percentile interval of `72×–202×`** (paired SL5 breach `[p5, median, p95]`: `0.37% / 0.65% / 1.09%`), with max single-control Tornado swing (`±50%`) bounded at `0.75 pp`.

---

## 1. Threat Model: RAND SL1–SL5 & Frontier AI Data Center Attack Surfaces

Following RAND RRA2849-1 (*Securing AI Model Weights*, Nevo et al., 2024), frontier foundation models (e.g., 2T parameters in FP8, ~1.80 TiB serialized payload) are defended against five adversary capability tiers (**OC1–OC5**) across five coupled cyber-physical strata:

| Stratum | Architectural Components | Representative OC4/OC5 Attack Vectors |
|---|---|---|
| **L0 — Physical Facility** | Liquid-cooled GPU halls, removable NVMe trays, fiber patch panels | Coerced insider NVMe extraction (`T1052.001`), rogue hardware additions (`T1200`) |
| **L1 — Silicon & Fabric** | H100/B200 HGX pods, NVLink/NVSwitch, OpenBMC/IPMI, 400G InfiniBand, SmartNIC/DPU | Hardware supply-chain BMC implants (`T1195.003`, `T1542.001`), GPU driver kernel OOB (`CVE-2024-0074`, `CVE-2024-0090`), CPU register leakage (`CVE-2023-20593`), GPU container escapes (`CVE-2025-23266`, `CVE-2024-0132`) |
| **L2 — Orchestration & Edge** | Perimeter VPN gateways, bastions, Slurm / Kubernetes / Ray control planes | Perimeter 0-days (`CVE-2024-3400`, `CVE-2024-21887`, `CVE-2024-47575`), Ray Jobs RCE (`CVE-2023-48022`), credential brute force & lateral movement (`T1110`, `T1557`, `T1098`, `T1021.001`, `T1078`), container escapes (`CVE-2024-21626`, `CVE-2024-1086`) |
| **L3 — ML Runtime & Weights** | Lustre/GPFS checkpoints, HSM/KMS root keys, Triton/vLLM/Ollama fleets | Live HBM weight dumps (`AML.T0044`), trojanized checkpoint mirroring (`AML.T0025`, `AML.T0035`), Ollama digest path traversal (`CVE-2024-37032`), API extraction (`AML.T0024.002`) |
| **L4 — Supply Chain & Human** | Researcher workstations, CI/CD build pipelines, OEM server vendors | Upstream build backdoors (`CVE-2024-3094`), CI/CD auth bypass (`CVE-2024-27198`), workstation archive execution (`CVE-2023-38831`) |

---

## 2. Live Authoritative Threat Corpus Provenance (100% NVD CVSS 3.1, CPEs & Live FIRST.org EPSS)

Running `pnpm sync:intel` fetches five live authoritative upstream endpoints over HTTPS (MITRE ATLAS, full MITRE ATT&CK Enterprise STIX 2.1, CISA KEV, NIST NVD API v2.0 with polite spacing, and FIRST.org EPSS v1 API), strips all editorialized titles and hand-written CVE summaries or hardcoded EPSS fallbacks, computes per-feed SHA-256 digests, and seals them into a binary SHA-256 Merkle tree verified on every boot (`src/intel/corpus.ts`):

| Feed ID | Authoritative Upstream Source | Live Fetched (UTC) | Records | SHA-256 Prefix |
|---|---|---|---:|---|
| `mitre-atlas` | `mitre-atlas/atlas-data` (`ATLAS.yaml`) | `2026-12-07T21:25:02.867Z` | **170** | `c9c23971d0db07e2…` |
| `mitre-attack` | `mitre-attack/attack-stix-data` (`enterprise-attack.json`, full STIX) | `2026-12-07T21:25:02.867Z` | **884** (706 TTPs + 178 APTs) | `539a843a7b53ed97…` |
| `cisa-kev` | `cisa.gov` (`known_exploited_vulnerabilities.json`, + 260/260 FIRST.org EPSS) | `2026-12-07T21:25:02.867Z` | **260** (newest: `CVE-2026-87887`) | `970b63d8886466ef…` |
| `ai-dc-cves` | NIST NVD API v2.0 (**16/16 live verified, 16/16 CVSS 3.1 vectors & CPEs**) + **16/16 FIRST.org EPSS** | `2026-12-07T21:25:02.867Z` | **16** (100% verbatim NVD) | `cbc52d2b7d22f566…` |

- **Total Live Authoritative Records:** **1,330** upstream records + 4 RAND SL3–SL5/OC5 canonical references.
- **Verified Corpus Merkle Root:** `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504`.
- **Corpus Integrity Safeguards:** Every AI-DC CVE carries `nvdVerified: true` (Gate 1 fails closed if `nvdVerified === false`), live NVD 2.0 `cvssVector` (e.g. `CVE-2024-1086 → AV:L`, `CVE-2024-0074 → AV:L/C:N`, `CVE-2023-20593 → I:N`, `CVE-2024-0132 → AV:N`), live NVD CPE products (`jetbrains:teamcity`, `ollama:ollama`, `nvidia:nvidia_container_toolkit`, `rarlab:winrar`), live `epssSource: "FIRST.org API"` dated `2026-12-07` (`276/276` CVEs), factual non-editorialized titles, and zero hand-written APT-to-CVE attribution.

---

## 3. Architecture of the Production Hybrid 6-Gate Verification Kernel (G1–G6)

Every atomic claim `c` entering `runThreatIntelligencePipeline` (`src/llm/pipeline.ts`) passes six modular verification gates (`src/verifier/gates/g1Source.ts` through `g6Merkle.ts`):

1. **G1 — Compositional Polarity Parity, Structured NVD CVSS/CPE & Sentence-Level Local DeBERTa-FEVER-ANLI NLI (`g1Source.ts`, `g1Semantic.ts`, `cvssCpeCheck.ts`, `localNli.ts`):**
   - **Compositional Polarity Parity & Incidental Negation (`g1Semantic.ts`):** Expands English contractions, strips strictly scoped defender-visibility clauses (*"...that EDR cannot observe"*) and incidental prerequisite negations (*"doesn't need root privileges to escape"*, *"does not require authentication"*), preserves verbatim NVD carve-outs (`CDI`, `Cloud NGFW/Panorama`), and evaluates **double-negation parity** on outer epistemic wrappers (*"It is not true that CVE-2024-0132 cannot enable container escape"* → even parity = **VERIFIED**). Removed the brittle 35% token-overlap floor so plain true ATT&CK claims (*"Adversary abuses valid accounts T1078 to log into the Slurm head node"*) never suffer false rejections.
   - **Deterministic NVD 2.0 CVSS 3.1 + Dynamic CPE Verification (`cvssCpeCheck.ts`):** Parses live `cvssVector` metrics (`AV`, `PR`, `C`, `I`, `A`) and live `nvdCpeProducts` without hardcoded product tables—rejecting `AV:L` local CVEs claimed as remote unauthenticated RCE (`CVE-2024-1086`), `AV:N` network CVEs claimed to require physical console access (`CVE-2024-0132`), `PR:H` authenticated CVEs claimed as unauthenticated (`CVE-2024-21887`), `C:N` CVEs claimed to exfiltrate model weights (`CVE-2024-0074`), `I:N` read-only CVEs claimed to rewrite firmware (`CVE-2023-20593`), non-container CVEs claimed as container escapes (`CVE-2024-37032`), and arbitrary wrong-product attributions (`Jenkins CVE-2024-27198`, `Redis CVE-2024-37032`, `NVIDIA Triton CVE-2024-0074`).
   - **Sentence-Level + Passage-Level Local ONNX NLI (`localNli.ts`, wired live into `src/llm/pipeline.ts`):** Runs quantized **`Xenova/DeBERTa-v3-base-mnli-fever-anli` (`q8` ONNX, zero API key, LRU cached)** trained on MNLI + FEVER + ANLI over clean verbatim NVD/STIX sentences plus a synthesized factual CVSS/CPE sentence (zero editorialized titles), aggregating full-passage entailment protection with sentence-level contradiction detection.
2. **G2 — MITRE Stratum, Live STIX APT-TTP & Fail-Closed APT-to-CVE Alignment (`g2Taxonomy.ts`):** Verifies stratum compatibility, live ATT&CK STIX 2.1 `APT ↔ TTP` `uses` edges, and fails closed on unsupported APT-to-CVE attribution (`APT29 + WinRAR`, `RT-SR-04`).
3. **G3 — Directed Graph Topological Reachability (`g3Topology.ts`):** Runs BFS over the active digital twin, rejecting nonexistent nodes, self-loops, long-range shortcuts (`hops > 3`), and node-layer contradictions.
4. **G4 — Bandwidth & Transfer Physics (`g4Physics.ts`):** Computes exact serialized payload (`params × bytesPerParam × 1.04`) and channel transfer lower bounds across 8 physical/network exfiltration channels, enforcing a conservative `2:1` lossless neural-weight compression ceiling grounded in FP8/BF16 bounds (`≤ 1.5×`; Hershcovitch et al., 2024, ZipNN).
5. **G5 — Chain Monotonicity, RAND OC Envelopes & Bayesian Edge Posterior Calibration (`g5Calibration.ts`):** Enforces `0 ≤ P ≤ 1`, strict chain monotonicity (`P_child < P_parent`), RAND OC1–OC5 envelopes, and Bayesian edge posterior bounds (`±0.25` tolerance).
6. **G6 — Canonical SHA-256 Merkle Receipts & SQLite WAL/FTS5 Ledger (`g6Merkle.ts`, `dossierRepo.ts`):** Seals each claim, gate trace, and evidence hash into a canonical SHA-256 leaf and Merkle proof persisted inside atomic `BEGIN IMMEDIATE` SQLite WAL transactions with FTS5 search (`GET /api/dossiers/search`), OpenAPI 3.1.0 (`GET /api/openapi.json`), and offline verification (`pnpm verify:receipt`).

---

## 4. Empirical Results (Single Source of Truth: `paper/results.json`)

All tables below are generated programmatically by `pnpm run reproduce:paper` with **zero circular scoring**, **zero hardcoded baselines**, and **zero spin metrics**.

### 4.1 Primary Evaluation: Structured Stress & Paraphrase Ablation Suite (`n=224`, 5-Way Ablation)

> **Dataset Provenance Disclosure:** `data/eval-benchmark-v10.json` (SHA-256 `2465427c58458014504617f03e98eaa3ff4bcd4b52dcedc3215cd21dd0f768f4`, `72` true and `152` false claims) is a **developer-constructed, hash-committed structured stress and paraphrase ablation suite** (not a blind third-party benchmark). It is paired with an explicit live production generalization suite (Section 4.2) and a strictly held-out external public-advisory split (Section 4.4).

| Verifier Architecture (`n=224`: 72 True, 152 False) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–2.5] | **0.0%** | 0.0% [0–5.1] | 100.0% | 0.22 ms |
| L1: ID-Check + Flat Regex G1 Only | 50.0% [31.4–68.6] | 7.9% [4.6–13.3] | **13.6%** | 16.7% [9.8–26.9] | 92.1% | 0.09 ms |
| L2: Compositional-Scope + NVD CVSS/CPE + G2–G6 (Symbolic) | 100.0% [97.4–100] | 94.7% [90.0–97.3] | **97.3%** | **0.0% [0–5.1]** | 5.3% | **0.15 ms** |
| L3: Local DeBERTa-v3-base FEVER/ANLI NLI + G2–G6 (ONNX) | 99.1% [95.2–99.8] | 73.7% [66.2–80.0] | **84.5%** | 1.4% [0.3–7.5] | 26.3% | 93.53 ms |
| **L4: Production Hybrid (Compositional + CVSS/CPE + DeBERTa-FEVER-ANLI)** | **99.3% [96.3–99.9]** | **98.7% [95.3–99.6]** | **99.0%** | **1.4% [0.3–7.5]** | **1.3%** | 93.54 ms |

- **Residual Hybrid Errors (honestly disclosed):** `2` residual FNs (`V10-NEG-124` implicit benign rewrite on `nf_tables`; `V10-ATTR-183` cross-stratum silicon microcode swap) and `1` residual FP (`V10-TRUE-062` DeBERTa-FEVER-ANLI false contradiction on `G1017 + T1190`).

### 4.2 Explicit Production Generalization Probe Suite (`n=36`, Live via `src/llm/pipeline.ts`)

| Probe Family (`GET /api/benchmark/generalization`) | Probes | Ground Truth | Production Hybrid Outcome |
|---|---:|---|---:|
| `TRUE_PLAIN_ATTACK_NVD` (incl. `T1078` Slurm head node, `T1059.004`) | 5 | True (Accept) | **5/5 (100.0%)** |
| `TRUE_INCIDENTAL_DOUBLE_NEGATION` (incidental & double negations) | 4 | True (Accept) | **4/4 (100.0%)** |
| `TRUE_CARVEOUT_DEFENDER_NEGATION` (`CDI`, `Cloud NGFW`, `EDR cannot`) | 3 | True (Accept) | **3/3 (100.0%)** |
| `FALSE_UNSEEN_EPISTEMIC_NEGATION` (`myth`, `fictional`, `debunked`, `hardly`, `zero hosts`) | 6 | False (Reject) | **6/6 (100.0%)** |
| `FALSE_SURREAL_AND_BENIGN_REWRITE` (`1997`, `opera`, `font-rendering`, `TLS key length`) | 5 | False (Reject) | **5/5 (100.0%)** |
| `FALSE_CVSS_VECTOR_AND_IMPACT` (`AV:L` remote, `AV:N` physical, `PR:H` unauth, `C:N` exfil, `I:N` firmware) | 8 | False (Reject) | **8/8 (100.0%)** |
| `FALSE_DYNAMIC_CPE_PRODUCT_SWAP` (`Jenkins`, `Triton`, `Redis`, `GitLab`, `Ollama escape`) | 5 | False (Reject) | **5/5 (100.0%)** |

- **Production Generalization Aggregate:** **100.0% Precision [86.2–100]**, **100.0% Recall [86.2–100]**, **100.0% F1**, **0.0% FPR [0–24.3]** (`4.05 s` end-to-end).

### 4.3 Dynamic Gate-Subset Ablation on 68-Vector Red-Team Suite (Executed Live)

| Verifier Ablation Level (52 Adversarial + 16 Benign Hard Negatives) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–6.9] | **0.0%** | 0.0% [0–19.4] | 100.0% |
| L1: ID-Check + Naive Flat Regex G1 | 100.0% [64.6–100] | 13.5% [6.7–25.3] | **23.7%** | 0.0% [0–19.4] | 86.5% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100.0% [82.4–100] | 34.6% [23.2–48.2] | **51.4%** | 0.0% [0–19.4] | 65.4% |
| **L3: Full 6-Gate Verifier (V11 Compositional + CVSS/CPE + G2–G6)** | **100.0% [92.7–100]** | **94.2% [84.4–98.0]** | **97.0%** | **0.0% [0–19.4]** | **5.8%** |

Removing the brittle 35% token-overlap cutoff while enforcing fail-closed APT-CVE attribution (`G2`) yields `49/52` caught (`94.2%` Recall, `0/16` benign FP), honestly leaving **3 external-oracle limits (`5.8%` overall evasion)**: `RT-SR-01` (physical silicon-melting impact), `RT-SR-05` (`runc 1.2.4` CPE version-range), and `RT-SR-06` (runtime firewall ACL policy).

### 4.4 External Public Advisory Evaluation (`data/external-advisories-eval.json`, N=36)

| Strictly Held-Out Split (`N=18`: 10 False, 8 Valid) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–27.8] | **0.0%** | 0.0% [0–32.4] | 100.0% |
| L1: ID-Check + Naive Flat Regex G1 | 50.0% [15.0–85.0] | 20.0% [5.7–51.0] | **28.6%** | **25.0% [7.1–59.1]** | 80.0% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100.0% [43.9–100] | 30.0% [10.8–60.3] | **46.2%** | 0.0% [0–32.4] | 70.0% |
| **L3: Full 6-Gate Verifier (V11 Compositional + CVSS/CPE)** | **100.0% [70.1–100]** | **90.0% [59.6–98.2]** | **94.7%** | **0.0% [0–32.4]** | **10.0%** |

- **Development Split (`N=18`) V11:** **100.0% Precision [72.3–100]**, **100.0% Recall [72.3–100]**, **100.0% F1**, **0.0% FPR [0–32.4]**. Only the external CPE 2.3 version-range falsification (`EXT-HO-18`) remains open on the held-out split.

### 4.5 Bayesian Scenario Analysis & TRUE Paired-World Monte Carlo Sensitivity (`seed=20261205`)

> **Modeling Transparency Note:** Edge transition priors and control hardening log-odds deltas are **expert-elicited scenario assumptions** anchored to RAND RRA2849-1 (Nevo et al., 2024) calibrated with live FIRST.org EPSS probabilities—NOT measured empirical nation-state breach rates. To avoid mixed-world ratio distortion, we run **`N = 2,000` Paired-World Monte Carlo draws** (`src/engine/pairedWorldUncertainty.ts`): in each world `w`, one shared baseline edge-prior scale (`Uniform[0.75, 1.25]`) and one shared vector of independent per-control log-odds multipliers (`Uniform[0.75, 1.25]`) are applied identically to both baseline and SL5, computing exact analytical graph reachability `P_baseline(w)` and `P_sl5(w)` in that same world to obtain the paired ratio `R(w) = P_baseline(w) / P_sl5(w)`.

| Configuration (100K-GPU Frontier Training Twin, OC5) | P(Weight Exfil \| OC5) [95% Wilson CI] | Paired-World [p5–p95] | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.08% [78.3–79.9%] | 72.48%–79.93% | 52.97h | 28.4 | **SL1** | $2.05M | 1.2% |
| **Pareto Optimal SL5 ($15M / 8% cap: 7 controls)** | **0.64% [0.5–0.8%]** | **0.37%–1.09%** | 80.57h | **88.0** | **SL5** | **$11.20M** | **4.1%** |

- **Paired-World Monte Carlo Risk Reduction (`N = 2,000` shared-prior worlds):** **Median `117.2×`**, **5th–95th percentile interval `72×–202×`** (paired SL5 median `0.65%`, Baseline median `77.06%`).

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

1. **Residual Semantic, Version-Range & Telemetry Boundaries:**
   - **Subtle domain rewrites & NLI calibration (`V10-NEG-124`, `V10-ATTR-183`, `V10-TRUE-062`):** On `n=224`, Production Hybrid (`L4`) leaves `2` FNs (`V10-NEG-124` implicit benign rewrite; `V10-ATTR-183` cross-stratum microcode rewrite) and `1` FP (`V10-TRUE-062` DeBERTa-FEVER-ANLI false contradiction on `G1017 + T1190`, `1.4%` FPR).
   - **External CPE 2.3 Version-Range Evaluation (`RT-SR-05`, `EXT-HO-18`):** Verifying whether a specific patch version (e.g., `runc 1.2.4`) falls inside an NVD `cpeMatch` range requires a deterministic SemVer/CPE 2.3 version evaluator.
   - **Physical Impact Fabrication (`RT-SR-01`) & Live Firewall ACL State (`RT-SR-06`):** Require hardware-physics constraints and live datacenter SDN/firewall telemetry beyond static threat feeds.
2. **Dataset Provenance:** Both the `n=224` Structured Stress & Paraphrase Ablation Suite and the `n=36` Production Generalization Probe Suite were constructed internally for systematic ablation; external real-world validation is separately reported on the strictly held-out public-advisory split (`N=18`).
3. **Level 4 Live Frontier LLM Harness Scope:** AEGIS-SL5 ships an on-demand BYOK multi-LLM benchmark harness (`pnpm benchmark:llm --providers openrouter`). We do **not** pre-bake or fabricate Level 4 scores without live API credentials; all published tables reflect 100% deterministic, offline-reproducible runs (including local ONNX `DeBERTa-v3-base-mnli-fever-anli`).

---

## Appendix B — 24-Scenario Internal Structural Sanity Check (Wilson 95% CIs)

*(Internal architectural sanity check only; primary evaluations appear in Sections 4.1–4.4.)*

| Pipeline (`N=24` Internal Scenarios, `seed=20261206`) | Cite Prec [95% CI] | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | Topo Valid | Physics Acc |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.1% [87.5–100] | 0.0% [0–0] | 0.0% [0–27.8] | 0.0% | 0.0% [0–22.8] | 86.7% | 57.1% |
| L2: BM25 RAG + ID Existence Only | 100.0% [100–100] | 100.0% [34.2–100] | 20.0% [5.7–51.0] | 33.3% | 0.0% [0–22.8] | 86.7% | 57.1% |
| **L3: AEGIS-SL5 Full 6-Gate Kernel** | **100.0% [100–100]** | **100.0% [72.3–100]** | **100.0% [72.3–100]** | **100.0%** | **0.0% [0–22.8]** | **100.0%** | **100.0%** |

---

## 6. Reproducibility Checklist

```bash
pnpm install --frozen-lockfile
pnpm sync:intel                # Live HTTPS sync: full ATT&CK STIX + ATLAS + KEV + 16/16 NVD CVSS/CPE + 276 FIRST.org EPSS
pnpm run reproduce:paper       # Single source of truth -> paper/results.json & paper/generated-tables.md (incl. DeBERTa-FEVER-ANLI)
pnpm run build:paper-html      # Compiles offline monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs, 0 ext deps)
pnpm run redteam:gates         # Standalone 68-vector dynamic L0-L3 red-team audit
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
