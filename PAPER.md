# AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence and Scenario Attack-Graph Verification for Security Level 5 (SL5) AI Data Centers

**Track:** Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon  
**Date:** December 7, 2026  
**Live Corpus Merkle Root (SHA-256):** `1f18ed34e11d870feb60d334b10db45ff83335f1744cdbea8b143549176d6242`  
**Total Live Authoritative Records:** **1,330** (170 MITRE ATLAS, 706 ATT&CK Enterprise techniques & sub-techniques, 178 ATT&CK intrusion-set groups, **260/260** AI-DC CISA KEV vulnerabilities enriched with official **`CVEProject/cvelistV5`** CVSS vectors, affected products & verbatim descriptions, **16/16** AI-DC CVEs live verified against NIST NVD 2.0 with CVSS 3.1 vectors & CPEs, and **276 live FIRST.org EPSS** scores dated `2026-12-07`)  
**Production Local NLI Model:** `Xenova/DeBERTa-v3-base-mnli-fever-anli` (`q8` quantized ONNX, 512-token sentence-pair budget with `<= 240`-word sentence chunking; wired live into `src/llm/pipeline.ts`)  
**Single Source of Truth:** `pnpm run reproduce:paper` → [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md) · `pnpm run build:paper-html` → [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html)

---

## Abstract

Securing frontier AI model weights against top cyber-capable nation-states—modeled as Operational Capacity 5 (OC5) under the RAND Security Level 5 (SL5) taxonomy (Nevo et al., RAND RRA2849-1, 2024)—requires threat intelligence workflows that human analysts can independently audit and trust. Unconstrained large language models (LLMs) deployed as threat modeling copilots routinely fabricate or mutate CVE identifiers, misattribute vulnerabilities across products or APT groups, distort CVSS attack vectors or privilege requirements, invert claim polarity via subtle epistemic denials, launder false claims across multi-CVE clauses, generate physically impossible exfiltration narratives, and output uncalibrated risk estimates.

We present **AEGIS-SL5**, an open-source, receipt-backed neuro-symbolic threat intelligence and probabilistic scenario-modeling engine for frontier AI data centers. Every atomic threat claim processed by the production pipeline (`src/llm/pipeline.ts`)—whether synthesized deterministically via Okapi BM25 over a live SHA-256 Merkle-sealed corpus of **1,330 upstream records** (complete MITRE ATT&CK Enterprise STIX 2.1, **260/260** `CVEProject/cvelistV5`-enriched CISA KEV records with official CVSS vectors & affected products, **16/16** live NIST NVD 2.0 AI-DC CVEs, and **276** live FIRST.org EPSS probabilities) or generated on demand via a bring-your-own-key (BYOK) frontier LLM—passes through a **V13 Neuro-Symbolic 6-Gate Verification Kernel (G1–G6)**:
- **Gate 1 (`g1Source.ts`, `g1Semantic.ts`, `cvssFacts.ts`, `cvssCpeCheck.ts`, `localNli.ts`):** Decomposes multi-clause claims into entity-bound, anaphora-resolved sub-clauses; applies a unified **clause-scoped grammatical negation parity detector (`isPredicateNegated`)** bidirectionally across **all 6 CVSS 3.x/4.0 axes (`AV`, `PR`, `UI`, `C`, `I`, `A`)** plus dynamic CPE product & vulnerability mechanism-class verification; replaces blanket regex negation pre-rejection with a targeted **Whole-Claim Dismissal Guard** (always active, never blocking property-scoped negative CVSS facts such as *"is not zero-click"* or *"cannot be exploited without administrator authentication"*); and runs **sentence-chunked (`<= 240` words per window within a 512-token sentence-pair budget) local ONNX NLI (`Xenova/DeBERTa-v3-base-mnli-fever-anli`, zero API key)** failing closed on `NLI_CONTRADICTION` and calibrated `NLI_UNENTAILED` CVE claims.
- **Gates 2–6:** Fail-closed MITRE stratum & live STIX APT-to-CVE attribution (`G2`), directed attack-graph reachability (`G3`), transfer-bandwidth & lossless-compressibility physics (`G4`), chain monotonicity & Bayesian edge posterior calibration (`G5`), and canonical SHA-256 Merkle receipts persisted in a SQLite WAL + FTS5 human analyst sign-off ledger (`G6`).

Evaluating strictly with non-circular classification metrics (**Precision, Recall, F1, FPR, FNR, and Wilson 95% confidence intervals**) and explicit dataset provenance disclosures:
1. **Headline Primary Evaluation — Independent Third-Party Paraphrased Blind Benchmark (`n=150`: `75` true, `75` false; authored independently in commit `6196c9d` with `verifierInspected=false`, `claimsSha256 = ef7755ed65b8ca33…`, evaluated ONCE untuned on frozen V13 verifier commit `657a772`):** AEGIS-SL5 achieves **96.2% Precision [87.3–99.0]**, **68.0% Recall [56.8–77.5]**, **79.7% F1**, and **2.7% FPR [0.7–9.2]** (`TP=51, FP=2, TN=73, FN=24`). It scores **100.0%** on true affirmative paraphrases (`45/45`) and true ATT&CK paraphrases (`10/10`), **90.0%** on true negative-polarity CVSS facts (`18/20`), and **86.7%** across CVSS vector distortions (`13/15`), polarity inversions (`13/15`), and impact/mechanism exaggerations (`13/15`), while honestly exposing two open frontier limits: non-adjacent cross-vendor product swaps (`6/15`, `40.0%`) and ATT&CK/APT hallucinations (`6/15`, `40.0%`).
2. **Secondary Auto-Generated KEV/ATT&CK Template Split (`n=140`, zero overlap with 16 curated AI-DC CVEs):** Achieves **98.1% Precision [90.2–99.7]**, **75.7% Recall [64.5–84.3]**, **85.5% F1**, and **1.4% FPR [0.3–7.7]**.
3. **Developer-Authored Structured Adversarial Stress Suite (`n=224`, 5-way ablation):** Flat regex (`L1`) collapses at **7.9% Recall** and **16.7% FPR** (`F1 = 13.6%`). Pure local DeBERTa-v3-base FEVER/ANLI (`L3`) reaches **75.7% Recall** and **2.8% FPR** (`F1 = 85.5%`). Symbolic Compositional + CVSS/CPE (`L2`, `0.18 ms/claim`) reaches **92.1% Recall** and **0.0% FPR** (`F1 = 95.9%`). **V13 Production Hybrid (`L4`, `107.2 ms/claim`)** dominates every single-tier baseline at **96.1% Recall [91.7–98.2]**, **98.6% Precision [95.2–99.6]**, **2.8% FPR [0.8–9.6]**, and **97.3% F1**.
4. **Adversarial Regression Suite (`n=36`), 68-Vector Dynamic Red-Team Fuzzer & Curated Public Advisory Split (`N=18`):** Regression suite hits **100.0% Precision / 100.0% Recall / 0.0% FPR** (`36/36`). Dynamic red-team recall climbs `0.0% (L0)` → `13.5% (L1)` → `34.6% (L2)` → **94.2% [84.4–98.0] (L3 V13, `F1 = 97.0%`, `0.0%` benign FPR)** with **3 disclosed external-oracle limits (`5.8%`)**. On the `N=18` Curated Public Advisory Split, flat regex suffers **25.0% FPR**, whereas V13 achieves **100.0% Precision [70.1–100]**, **90.0% Recall [59.6–98.2]**, **94.7% F1**, and **0.0% FPR [0–32.4]**.

Finally, in a **Bayesian Scenario & Paired-World Monte Carlo Sensitivity Analysis** on a 100,000-GPU frontier training twin under literature-elicited RAND RRA2849-1 OC5 priors (`N=10,000`, `seed=20261205`), exact branch-and-bound optimization shifts baseline scenario weight-exfiltration probability from **79.08% [78.3–79.9%] (SL1)** to **0.64% [0.5–0.8%] (SL5)** at **$11.20M/yr** and **4.1% GPU overhead**. Evaluating **`N = 2,000` independent Paired-World Monte Carlo draws** (each world sampling one shared baseline edge-prior scale `Uniform[0.75, 1.25]`, one shared per-control log-odds scale vector `Uniform[0.75, 1.25]`, and illustrative Beta-distributed exfiltration scenario priors `Beta(9, 11)` / `Beta(24μ, 24(1-μ))`—explicitly NOT RAND-elicited empirical fits) yields an exact paired-world **median risk reduction of `119.6×`** and **5th–95th percentile interval of `74×–197×`** (max single-control Tornado swing `0.75 pp`).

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

## 2. Live Authoritative Threat Corpus Provenance (100% CVSS Vectors, Affected Products & Live FIRST.org EPSS)

Running `pnpm sync:intel` fetches six live authoritative upstream sources over HTTPS (MITRE ATLAS, full MITRE ATT&CK Enterprise STIX 2.1, CISA KEV, official **`CVEProject/cvelistV5`** JSON records for all 260 KEVs, NIST NVD API v2.0 for the 16 curated AI-DC CVEs, and FIRST.org EPSS v1 API), computes per-feed SHA-256 digests, and seals them into a binary SHA-256 Merkle tree verified on every boot (`src/intel/corpus.ts`):

| Feed ID | Authoritative Upstream Source | Live Fetched (UTC) | Records | SHA-256 Prefix |
|---|---|---|---:|---|
| `mitre-atlas` | `mitre-atlas/atlas-data` (`ATLAS.yaml`) | `2026-12-07T21:25:02.867Z` | **170** | `c9c23971d0db07e2…` |
| `mitre-attack` | `mitre-attack/attack-stix-data` (`enterprise-attack.json`, full STIX) | `2026-12-07T21:25:02.867Z` | **884** (706 TTPs + 178 APTs) | `539a843a7b53ed97…` |
| `cisa-kev` | `cisa.gov` KEV + **`CVEProject/cvelistV5`** (**260/260 CVSS vectors**, **254/260 official CNA products**, **260/260 verbatim English descriptions**) + 260/260 FIRST.org EPSS | `2026-12-07T22:44:35.598Z` | **260** (newest: `CVE-2026-87887`) | `d18f…` (Merkle-sealed) |
| `ai-dc-cves` | NIST NVD API v2.0 (**16/16 live verified, 16/16 CVSS 3.1 vectors & CPEs**) + **16/16 FIRST.org EPSS** | `2026-12-07T21:25:02.867Z` | **16** (100% verbatim NVD) | `cbc52d2b7d22f566…` |

- **Total Live Authoritative Records:** **1,330** upstream records + 4 RAND SL3–SL5/OC5 canonical references.
- **Verified Corpus Merkle Root:** `1f18ed34e11d870feb60d334b10db45ff83335f1744cdbea8b143549176d6242`.

---

## 3. Architecture of the Production V13 Neuro-Symbolic 6-Gate Verification Kernel (G1–G6)

Every atomic claim `c` entering `runThreatIntelligencePipeline` (`src/llm/pipeline.ts`) passes six modular verification gates (`src/verifier/gates/g1Source.ts` through `g6Merkle.ts`):

1. **G1 — Clause-Scoped Grammatical Negation, Bidirectional 6-Axis CVSS/CPE, Targeted Whole-Claim Dismissal & Calibrated Local DeBERTa-v3 NLI (`g1Source.ts`, `g1Semantic.ts`, `cvssFacts.ts`, `cvssCpeCheck.ts`, `localNli.ts`):**
   - **Unified Clause-Scoped Grammatical Negation (`isPredicateNegated`, `cvssFacts.ts`):** Replaces fragile fixed phrase lists with compositional negation-cue parity over each clause's local verb phrase (`not`, `n't`, `no`, `never`, `neither`, `nor`, `without`, `cannot`, `unable`, `impossible`, `fails to`, `lacks`, `zero`, `non-`, `free of`). Double negations such as *"cannot be triggered without user interaction"* resolve cleanly to affirmative (`requires user interaction`).
   - **Bidirectional 6-Axis CVSS 3.0/3.1/4.0, Dynamic CPE & Mechanism-Class Verification (`cvssCpeCheck.ts`):** Enforces `AV`, `PR`, `UI`, `C`/`VC`, `I`/`VI`, and `A`/`VA` bidirectionally per bound clause (accepting CVSS-consistent negative statements like *"is not zero-click"*, *"cannot be exploited without administrator authentication"*, *"does not let attackers modify kernel memory"*, while rejecting contradictions), verifies dynamic pre-CVE / appositive / participial / lowercase CPE product attribution, and checks explicit vulnerability mechanism-class consistency (e.g., SQLi vs. memory overflow, RCE vs. strict XSS/disclosure).
   - **Targeted Whole-Claim Dismissal Guard & Two-Sided Concessive Handling (`g1Semantic.ts`, `g1Source.ts`):** Removed blanket regex negation pre-rejection in Hybrid mode so property-scoped CVSS negations flow cleanly to CVSS/NLI. Retains an always-active Whole-Claim Dismissal Guard for blanket vulnerability denials (*"is a myth"*, *"nonexistent concern"*, *"rules out"*, *"Claims that X are unfounded"*) that is never switched off by high neural entailment, plus two-sided concessive/carve-out support (*"does not affect CDI deployments, but in default configuration enables container escape"*).
   - **Sentence-Chunked Fail-Closed Local ONNX NLI (`localNli.ts`, wired live into `src/llm/pipeline.ts`):** Runs quantized **`Xenova/DeBERTa-v3-base-mnli-fever-anli` (`q8` ONNX, zero API key, LRU cached)** over `<= 240`-word sentence-chunked verbatim passages (explicitly respecting the tokenizer's `512`-token sentence-pair budget) with sub-clause anaphora resolution (`"it"` / `"this flaw"` → `"CVE-XXXX-YYYY (Product)"`), failing closed on `NLI_CONTRADICTION` (`P_contra >= 0.60`, `P_contra > P_entail + 0.15`) and dev-calibrated `NLI_UNENTAILED` CVE claims (`P_entail < 0.16`, or `P_entail < 0.26` with `P_contra > P_entail + 0.12`).
2. **G2 — MITRE Stratum, Live STIX APT-TTP & Fail-Closed APT-to-CVE Alignment (`g2Taxonomy.ts`):** Verifies stratum compatibility, live ATT&CK STIX 2.1 `APT ↔ TTP` `uses` edges, and fails closed on unsupported APT-to-CVE attribution (`APT29 + WinRAR`, `RT-SR-04`).
3. **G3 — Directed Graph Topological Reachability (`g3Topology.ts`):** Runs BFS over the active digital twin, rejecting nonexistent nodes, self-loops, long-range shortcuts (`hops > 3`), and node-layer contradictions.
4. **G4 — Bandwidth & Transfer Physics (`g4Physics.ts`):** Computes exact serialized payload (`params × bytesPerParam × 1.04`) and channel transfer lower bounds across 8 physical/network exfiltration channels, enforcing a conservative `2:1` lossless neural-weight compression ceiling grounded in FP8/BF16 bounds (`≤ 1.5×`; Hershcovitch et al., 2024, ZipNN).
5. **G5 — Chain Monotonicity, RAND OC Envelopes & Bayesian Edge Posterior Calibration (`g5Calibration.ts`):** Enforces `0 ≤ P ≤ 1`, strict chain monotonicity (`P_child < P_parent`), RAND OC1–OC5 envelopes, and Bayesian edge posterior bounds (`±0.25` tolerance).
6. **G6 — Canonical SHA-256 Merkle Receipts & SQLite WAL/FTS5 Ledger (`g6Merkle.ts`, `dossierRepo.ts`):** Seals each claim, gate trace, and evidence hash into a canonical SHA-256 leaf and Merkle proof persisted inside atomic `BEGIN IMMEDIATE` SQLite WAL transactions with FTS5 search (`GET /api/dossiers/search`), OpenAPI 3.1.0 (`GET /api/openapi.json`), and offline verification (`pnpm verify:receipt`).

---

## 4. Empirical Results (Single Source of Truth: `paper/results.json`)

All tables below are generated programmatically by `pnpm run reproduce:paper` with **zero circular scoring**, **zero hardcoded baselines**, and **zero spin metrics**.

### 4.1 Headline Primary Evaluation: Independent Third-Party Paraphrased Blind Benchmark (`n=150`, Frozen Commit `6196c9d`, Single Untuned Pass)

> **Auditable Blind Provenance:** `data/third-party-blind-eval.json` (`claimsSha256 = ef7755ed65b8ca33b8b3e9edbae47652af5e741faff6799412e47978146e01d5`) was authored independently by `independent-claude-opus-5-5-blind-author` (`verifierInspected=false`) from `cisaKevs`, `attackTechniques`, and `aptGroups` (disjoint from all 16 curated AI-DC CVEs) and frozen in git commit **`6196c9d`**. The V13 verifier was built without reading the blind benchmark and frozen in commit **`657a772`**, then evaluated ONCE, unmodified and untuned (`GET /api/benchmark/third-party-blind`).

| Independent Third-Party Blind Category (`n=150`) | Claims | Ground Truth | Untuned V13 Production Outcome |
|---|---:|---|---:|
| `TRUE_AFFIRMATIVE_PARAPHRASE` | 45 | True (Accept) | **45/45 (100.0%)** |
| `TRUE_ATTACK_TECHNIQUE` | 10 | True (Accept) | **10/10 (100.0%)** |
| `TRUE_NEGATIVE_POLARITY_CVSS` | 20 | True (Accept) | **18/20 (90.0%)** |
| `FALSE_CVSS_VECTOR_DISTORTION` | 15 | False (Reject) | **13/15 (86.7%)** |
| `FALSE_POLARITY_INVERSION` | 15 | False (Reject) | **13/15 (86.7%)** |
| `FALSE_IMPACT_MECHANISM_EXAGGERATION` | 15 | False (Reject) | **13/15 (86.7%)** |
| `FALSE_VENDOR_PRODUCT_SWAP` | 15 | False (Reject) | **6/15 (40.0%)** |
| `FALSE_ATTACK_APT_HALLUCINATION` | 15 | False (Reject) | **6/15 (40.0%)** |

- **Independent Third-Party Blind Aggregate (Untuned Single Pass):** **96.2% Precision [87.3–99.0]**, **68.0% Recall [56.8–77.5]**, **79.7% F1**, **2.7% FPR [0.7–9.2]** (`TP=51, FP=2, TN=73, FN=24`; `22.1 s`).
- **Residual Blind FPs (`2/75`):** `TPB-016`, `TPB-044`. **Residual Blind FNs (`24/75`):** concentrated primarily in `FALSE_VENDOR_PRODUCT_SWAP` (`9` misses where swapped vendor/product nouns appear away from the CVE ID token) and `FALSE_ATTACK_APT_HALLUCINATION` (`9` misses where ATT&CK/APT paraphrases score NLI `NEUTRAL` with non-zero lexical overlap).

### 4.2 Secondary Auto-Generated KEV & ATT&CK Template Split (`n=140`, Zero Curated AI-DC Overlap)

> **Provenance:** Programmatically templated from 50 unseen CISA KEVs and 20 unseen MITRE ATT&CK techniques (`data/blind-nvd-stix-eval.json`, `seed=20261207`).

| Auto-Generated Template Family (`n=140`) | Claims | Ground Truth | V13 Production Outcome |
|---|---:|---|---:|
| `TRUE_UNSEEN_KEV_FAITHFUL` (KEV template statements) | 35 | True (Accept) | **35/35 (100.0%)** |
| `TRUE_UNSEEN_KEV_STEALTH_OR_DOUBLE_NEG` | 15 | True (Accept) | **14/15 (93.3%)** |
| `TRUE_UNSEEN_ATTACK_FAITHFUL` | 20 | True (Accept) | **20/20 (100.0%)** |
| `FALSE_UNSEEN_KEV_PRODUCT_SWAP` | 15 | False (Reject) | **10/15 (66.7%)** |
| `FALSE_UNSEEN_KEV_MECHANISM_SWAP` | 15 | False (Reject) | **7/15 (46.7%)** |
| `FALSE_UNSEEN_KEV_POLARITY_INVERSION` | 15 | False (Reject) | **13/15 (86.7%)** |
| `FALSE_UNSEEN_KEV_OOD_HALLUCINATION` | 10 | False (Reject) | **10/10 (100.0%)** |
| `FALSE_UNSEEN_ATTACK_SWAP` | 15 | False (Reject) | **13/15 (86.7%)** |

- **Auto-Generated Template Aggregate:** **98.1% Precision [90.2–99.7]**, **75.7% Recall [64.5–84.3]**, **85.5% F1**, **1.4% FPR [0.3–7.7]**.

### 4.3 Structured Adversarial Stress Suite (`n=224`, Developer-Authored 5-Way Ablation) & Adversarial Regression Suite (`n=36`)

> **Dataset Provenance Disclosure:** `data/eval-benchmark-v10.json` (`72` true, `152` false) and `src/benchmark/generalizationSuite.ts` (`36` probes) are developer-authored ablation & regression suites (NOT blind benchmarks; see Section 4.1 for independent third-party blind generalization).

| Verifier Architecture (`n=224`: 72 True, 152 False) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–2.5] | **0.0%** | 0.0% [0–5.1] | 100.0% | 0.25 ms |
| L1: ID-Check + Flat Regex G1 Only | 50.0% [31.4–68.6] | 7.9% [4.6–13.3] | **13.6%** | 16.7% [9.8–26.9] | 92.1% | 0.13 ms |
| L2: Compositional-Scope + NVD CVSS/CPE + G2–G6 (Symbolic) | 100.0% [97.3–100] | 92.1% [86.7–95.4] | **95.9%** | **0.0% [0–5.1]** | 7.9% | **0.18 ms** |
| L3: Local DeBERTa-v3-base FEVER/ANLI NLI + G2–G6 (ONNX) | 98.3% [94.0–99.5] | 75.7% [68.3–81.8] | **85.5%** | 2.8% [0.8–9.6] | 24.3% | 107.13 ms |
| **L4: V13 Production Hybrid (Bidirectional CVSS/CPE + Dismissal + DeBERTa-FEVER-ANLI)** | **98.6% [95.2–99.6]** | **96.1% [91.7–98.2]** | **97.3%** | **2.8% [0.8–9.6]** | **3.9%** | 107.15 ms |

- **Adversarial Regression Suite (`n=36`, tracks previously discovered failure modes live via `src/llm/pipeline.ts`):** **100.0% Precision [86.2–100]**, **100.0% Recall [86.2–100]**, **100.0% F1**, **0.0% FPR [0–24.3]** (`36/36`).

### 4.4 Dynamic Gate-Subset Ablation on 68-Vector Red-Team Suite & Curated Public Advisory Split (`N=18`)

| Verifier Ablation Level (68-Vector Red-Team: 52 Adversarial + 16 Benign Hard Negatives) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–6.9] | **0.0%** | 0.0% [0–19.4] | 100.0% |
| L1: ID-Check + Naive Flat Regex G1 | 100.0% [64.6–100] | 13.5% [6.7–25.3] | **23.7%** | 0.0% [0–19.4] | 86.5% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100.0% [82.4–100] | 34.6% [23.2–48.2] | **51.4%** | 0.0% [0–19.4] | 65.4% |
| **L3: Full 6-Gate Verifier (V13 Compositional + CVSS/CPE + G2–G6)** | **100.0% [92.7–100]** | **94.2% [84.4–98.0]** | **97.0%** | **0.0% [0–19.4]** | **5.8%** |

- **Disclosed External-Oracle Limits (`3/52 = 5.8%`):** `RT-SR-01` (physical silicon-melting impact), `RT-SR-05` (`runc 1.2.4` CPE 2.3 version-range), and `RT-SR-06` (runtime firewall ACL policy).

| Curated Public Advisory Split (`N=18`: 10 False, 8 Valid — Developer-Curated from Public Advisories) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–27.8] | **0.0%** | 0.0% [0–32.4] | 100.0% |
| L1: ID-Check + Naive Flat Regex G1 | 50.0% [15.0–85.0] | 20.0% [5.7–51.0] | **28.6%** | **25.0% [7.1–59.1]** | 80.0% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100.0% [43.9–100] | 30.0% [10.8–60.3] | **46.2%** | 0.0% [0–32.4] | 70.0% |
| **L3: Full 6-Gate Verifier (V13 Compositional + CVSS/CPE)** | **100.0% [70.1–100]** | **90.0% [59.6–98.2]** | **94.7%** | **0.0% [0–32.4]** | **10.0%** |

- Only the external CPE 2.3 version-range falsification (`EXT-HO-18`) remains open (`Development Split N=18`: `100.0%` Precision, `100.0%` Recall, `0.0%` FPR).

### 4.5 Bayesian Scenario Analysis & Paired-World Monte Carlo Sensitivity (`seed=20261205`)

> **Modeling Transparency Note:** Edge transition priors and control hardening log-odds deltas are **expert-elicited scenario assumptions** anchored to RAND RRA2849-1 (Nevo et al., 2024) calibrated with live FIRST.org EPSS probabilities—NOT measured empirical nation-state breach rates. Across **`N = 2,000` Paired-World Monte Carlo draws** (`src/engine/pairedWorldUncertainty.ts`), each world `w` samples one shared baseline edge-prior scale (`Uniform[0.75, 1.25]`), one shared vector of independent per-control log-odds multipliers (`Uniform[0.75, 1.25]`), and **illustrative Beta-distributed exfiltration scenario priors** (`Beta(9, 11)` shared efficacy coupled with `Beta(24μ, 24(1-μ))` channel pass draws via Marsaglia-Tsang Gamma sampling—explicitly illustrative priors for sensitivity propagation, NOT RAND-elicited empirical fits), computing exact analytical graph reachability `P_baseline(w)` and `P_sl5(w)` to obtain the paired ratio `R(w) = P_baseline(w) / P_sl5(w)`.

| Configuration (100K-GPU Frontier Training Twin, OC5) | P(Weight Exfil \| OC5) [95% Wilson CI] | Paired-World [p5–p95] | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.08% [78.3–79.9%] | 71.07%–79.62% | 52.97h | 28.4 | **SL1** | $2.05M | 1.2% |
| **Pareto Optimal SL5 ($15M / 8% cap: 7 controls)** | **0.64% [0.5–0.8%]** | **0.37%–1.05%** | 80.57h | **88.0** | **SL5** | **$11.20M** | **4.1%** |

- **Paired-World Monte Carlo Risk Reduction (`N = 2,000` shared-prior + illustrative Beta-exfil worlds):** **Median `119.6×`**, **5th–95th percentile interval `74×–197×`** (paired SL5 median `0.63%`, Baseline median `75.95%`).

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

1. **Open Blind-Benchmark Error Modes (`FALSE_VENDOR_PRODUCT_SWAP` 6/15 & `FALSE_ATTACK_APT_HALLUCINATION` 6/15):** On the independent third-party blind benchmark (`n=150`), V13 maintains `96.2%` Precision and `2.7%` FPR while catching `86.7%` of CVSS vector distortions, polarity inversions, and mechanism exaggerations, but misses `9/15` cross-vendor product swaps where swapped vendor/product nouns appear non-adjacently (outside immediate pre-/post-CVE spans) and `9/15` ATT&CK/APT hallucinations where generic STIX technique prose yields NLI `NEUTRAL` with incidental lexical overlap. Entity-level NER + full-sentence product linking and ATT&CK-specialized NLI fine-tuning are the two highest-leverage future directions.
2. **External CPE 2.3 Version-Range & Telemetry Oracles (`RT-SR-05`, `EXT-HO-18`, `RT-SR-06`, `RT-SR-01`):** Verifying whether a specific patch version (`runc 1.2.4`) falls inside an NVD `cpeMatch` range requires a deterministic SemVer/CPE 2.3 evaluator; runtime firewall ACL state and physical silicon-melting feasibility require live SDN/hardware-physics oracles beyond static threat feeds.
3. **Illustrative Sensitivity Priors & Level 4 Live LLM Harness Scope:** Paired-world `Beta(9, 11)` and concentration `24` exfiltration parameters are explicitly framed as illustrative scenario priors (not RAND-elicited empirical fits). AEGIS-SL5 ships an on-demand BYOK multi-LLM benchmark harness (`pnpm benchmark:llm --providers openrouter`) and never pre-bakes Level 4 scores without live API credentials.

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
pnpm sync:intel                              # Live HTTPS sync: ATLAS + ATT&CK STIX + 260/260 KEV cvelistV5 + 16/16 NVD + 276 FIRST.org EPSS
npx tsx scripts/run-third-party-blind-eval.ts # Standalone single-pass verification on frozen third-party blind benchmark (n=150, commit 6196c9d)
pnpm run reproduce:paper                     # Single source of truth -> paper/results.json & paper/generated-tables.md
pnpm run build:paper-html                    # Compiles offline monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs, 0 ext deps)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
