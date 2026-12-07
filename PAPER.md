# AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence and Scenario Attack-Graph Verification for Security Level 5 (SL5) AI Data Centers

**Track:** Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon  
**Date:** December 7, 2026  
**Live Corpus Merkle Root (SHA-256):** `92b857db02960b846eebcd58cd0b82cb7d822a27de0c850cd31155614ab8abce`  
**Total Live Authoritative Records:** **1,330** (170 MITRE ATLAS, 706 ATT&CK Enterprise techniques & sub-techniques, 178 ATT&CK intrusion-set groups, 260 AI-DC CISA KEV vulnerabilities, 16 AI-DC CVEs verified against NIST NVD 2.0)  
**Single Source of Truth:** `pnpm run reproduce:paper` → [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md) · `pnpm run build:paper-html` → [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html)

---

## Abstract

Securing frontier AI model weights against top cyber-capable nation-states—modeled as Operational Capacity 5 (OC5) under the RAND Security Level 5 (SL5) taxonomy (Nevo et al., RAND RRA2849-1, 2024)—requires threat intelligence workflows that human analysts can independently audit and trust. Unconstrained large language models (LLMs) deployed as threat modeling copilots routinely fabricate or mutate CVE identifiers, misapply valid MITRE ATT&CK techniques to incompatible architectural strata, invert claim polarity, generate ungrounded or physically impossible exfiltration narratives, and output uncalibrated risk estimates.

We present **AEGIS-SL5**, an open-source, receipt-backed neuro-symbolic threat intelligence and probabilistic scenario-modeling engine for frontier AI data centers. Every atomic threat claim—synthesized deterministically via Okapi BM25 over a live SHA-256 Merkle-sealed corpus of **1,330 upstream records** (including the **complete** MITRE ATT&CK Enterprise STIX 2.1 taxonomy and verbatim NIST NVD 2.0 / CISA KEV descriptions) or generated on demand via a bring-your-own-key (BYOK) frontier LLM—passes through a **6-Gate Deterministic Verification Kernel (G1–G6)** enforcing citation existence, clause-scoped polarity & entity/mechanism grounding (`G1`), MITRE stratum & live STIX APT-TTP alignment (`G2`), directed attack-graph reachability (`G3`), transfer-bandwidth & lossless-compressibility physics (`G4`), chain probability monotonicity & Bayesian edge posterior bounds (`G5`), and canonical SHA-256 Merkle receipts persisted in a versioned SQLite WAL + FTS5 human analyst sign-off ledger (`G6`).

To eliminate circular metrics and hardcoded historical baselines, we evaluate AEGIS-SL5 exclusively with standard, non-circular classification metrics (**Precision, Recall, F1, FPR, FNR, and Wilson 95% confidence intervals**) computed dynamically across live gate-subset ablations (**L0 Raw → L1 ID+Flat-Regex → L2 Corpus+Taxonomy+Topology → L3 Full 6-Gate V9**) on three independent suites:
1. **24-Scenario Structural Ablation:** Full 6-Gate (`L3`) reaches **100.0% Precision [72.3–100]**, **100.0% Recall [72.3–100]**, **100.0% F1**, and **0.0% FPR [0–22.8]** vs. `L2` BM25 RAG + ID (`20.0% Recall`, `33.3% F1`), with clean 1-to-1 gate attribution across all 7 violation classes.
2. **68-Vector Adversarial Red-Team Suite (Dynamic L0–L3 Ablation):** Recall rises dynamically from **0.0% (L0)** → **13.5% (L1 Regex)** → **32.7% (L2 Corpus+Taxon+Topo)** → **92.3% [81.8–97.0%] (L3 Full V9, `F1 = 96.0%`, `0.0%` FPR across 16 benign hard negatives)**, while explicitly disclosing **4 remaining external-oracle limits (`7.7%`)** requiring NLI, CPE 2.3 version-range evaluation, external campaign-attribution graphs, or live firewall ACL telemetry.
3. **36-Claim External Public Advisory Dataset (18 Dev + 18 Strictly Held-Out):** On the strictly held-out split (`N=18`, zero self-describing strawmen), flat regex (`L1`) suffers **25.0% FPR** on valid defender-visibility negations (`"...that EDR cannot observe"`), whereas V9 scoped polarity + entity grounding achieves **100.0% Precision [67.6–100]**, **80.0% Recall [49.0–94.3]**, **88.9% F1**, and **0.0% FPR [0–32.4]**, transparently documenting both a held-out multi-word paraphrase miss (`EXT-HO-12`) and an external CPE version-range limit (`EXT-HO-18`).

Finally, in a **Bayesian Scenario & Tornado Sensitivity Analysis** on a 100,000-GPU frontier training digital twin under literature-elicited RAND RRA2849-1 OC5 priors (`N=10,000`, `seed=20261205`), exact branch-and-bound selection reduces scenario weight-exfiltration probability **82×** from **79.57% [78.8–80.3%] (SL1)** to **0.97% [0.8–1.2%] (SL5)** at **$10.00M/yr** and **2.2% GPU overhead**; perturbing every active control's log-odds prior by **±50%** keeps scenario breach risk tightly bounded in **`0.59%–1.44%`** (max swing `0.84 pp`).

---

## 1. Threat Model: RAND SL1–SL5 & Frontier AI Data Center Attack Surfaces

Following RAND RRA2849-1 (*Securing AI Model Weights*, Nevo et al., 2024), frontier foundation models (e.g., 2T parameters in FP8, ~1.80 TiB serialized payload) are defended against five adversary capability tiers (**OC1–OC5**) across five coupled cyber-physical strata:

| Stratum | Architectural Components | Representative OC4/OC5 Attack Vectors |
|---|---|---|
| **L0 — Physical Facility** | Liquid-cooled GPU halls, removable NVMe trays, fiber patch panels | Coerced insider NVMe extraction (`T1052.001`), rogue hardware additions (`T1200`) |
| **L1 — Silicon & Fabric** | H100/B200 HGX pods, NVLink/NVSwitch, OpenBMC/IPMI, 400G InfiniBand, SmartNIC/DPU | Hardware supply-chain BMC implants (`T1195.003`, `T1542.001`), PCIe DMA / UEFI bootkits (`T1014`), RDMA snooping (`T1048`), GPU container escapes (`CVE-2025-23266`, `CVE-2024-0132`) |
| **L2 — Orchestration & Edge** | Perimeter VPN gateways, bastions, Slurm / Kubernetes / Ray control planes | Perimeter 0-days (`CVE-2024-3400`, `CVE-2024-21887`, `CVE-2024-47575`), Ray Jobs RCE (`CVE-2023-48022`), credential brute force & lateral movement (`T1110`, `T1557`, `T1098`, `T1021.001`), container escapes (`CVE-2024-21626`, `CVE-2024-1086`) |
| **L3 — ML Runtime & Weights** | Lustre/GPFS checkpoints, HSM/KMS root keys, Triton/vLLM/Ollama fleets | Live HBM weight dumps (`AML.T0044`), trojanized checkpoint mirroring (`AML.T0025`, `AML.T0035`), model-registry traversal (`CVE-2024-37032`), API extraction (`AML.T0024.002`) |
| **L4 — Supply Chain & Human** | Researcher workstations, CI/CD build pipelines, OEM server vendors | Upstream build backdoors (`CVE-2024-3094`), CI/CD auth bypass (`CVE-2024-27198`), workstation spearphishing (`CVE-2023-38831`) |

---

## 2. Live Authoritative Threat Corpus Provenance (Zero Whitelist Truncation)

Running `pnpm sync:intel` fetches four authoritative public feeds over HTTPS, computes per-feed SHA-256 digests, and commits them into a binary SHA-256 Merkle tree verified on every boot (`src/intel/corpus.ts`). Unlike truncated fixture sets, AEGIS-SL5 ingests the **complete** live MITRE ATT&CK Enterprise STIX 2.1 taxonomy (all active techniques, sub-techniques, and intrusion sets—so valid techniques such as `T1110`, `T1557`, `T1098`, and `T1021.001` are never falsely rejected) and populates CVE descriptions directly from verbatim **NIST NVD 2.0** English descriptions and **CISA KEV** descriptions:

| Feed ID | Authoritative Upstream Source | Live Fetched (UTC) | Records | SHA-256 Prefix |
|---|---|---|---:|---|
| `mitre-atlas` | `mitre-atlas/atlas-data` (`ATLAS.yaml`) | `2026-12-07T20:02:26.975Z` | **170** | `c9c23971d0db07e2…` |
| `mitre-attack` | `mitre-attack/attack-stix-data` (`enterprise-attack.json`, full STIX) | `2026-12-07T20:02:26.975Z` | **884** (706 TTPs + 178 APTs) | `539a843a7b53ed97…` |
| `cisa-kev` | `cisa.gov` (`known_exploited_vulnerabilities.json`, AI-DC filtered) | `2026-12-07T20:02:26.975Z` | **260** (newest: `CVE-2026-87887`) | `970b63d8886466ef…` |
| `ai-dc-cves` | NIST NVD API v2.0 + CISA KEV verbatim English descriptions | `2026-12-07T20:02:26.975Z` | **16** (10/16 live NVD 2.0 verified) | `9c33d5f7e49578c8…` |

- **Total Live Authoritative Records:** **1,330** upstream records + 4 RAND SL3–SL5/OC5 canonical references.
- **Verified Corpus Merkle Root:** `92b857db02960b846eebcd58cd0b82cb7d822a27de0c850cd31155614ab8abce`.

---

## 3. Architecture of the 6-Gate Deterministic Verification Kernel (G1–G6)

Every atomic claim `c` passes six modular deterministic gates (`src/verifier/gates/g1Source.ts` through `g6Merkle.ts`), each individually toggleable for dynamic gate-subset ablation:

1. **G1 — Source Existence, Clause-Scoped Polarity & Entity/Mechanism Grounding (`g1Source.ts`, `g1Semantic.ts`):** Resolves all cited IDs against the 1,330-record Merkle corpus. Applies **clause-scoped polarity analysis** distinguishing exploitability denials (*"poses no risk of escaping"*, *"is not exploitable for"*, *"cannot escape"*, *"carries zero risk"*) from defender-visibility negations in subordinate clauses (*"...that EDR cannot observe"*, *"...which SIEM fails to detect"*). Evaluates **substantive entity and mechanism grounding** after stripping citation IDs and generic AI-datacenter scaffolding tokens (`H100`, `host`, `cluster`), rejecting out-of-domain nonsense (*"turns H100 hosts into quantum teleporters"*) with 0% mechanism overlap.
2. **G2 — MITRE Stratum & Live STIX APT-TTP Alignment (`g2Taxonomy.ts`):** Verifies cited concrete techniques/CVEs govern the claimed architectural stratum (preventing wildcard `RAND-SL5` tags from masking mismatches while honoring verified cross-layer graph edges) and verifies live ATT&CK STIX 2.1 `APT ↔ TTP` `uses` edges.
3. **G3 — Directed Graph Topological Reachability (`g3Topology.ts`):** Runs breadth-first search over the active digital twin (`frontier-100k-training`, `sovereign-inference-fleet`, `airgapped-sl5-vault`, or custom SQLite YAML/JSON imports), rejecting non-existent nodes, self-loops, long-range shortcuts (`hops > 3`), and node-layer contradictions.
4. **G4 — Bandwidth & Transfer Physics (`g4Physics.ts`):** Computes exact serialized payload (`params × bytesPerParam × 1.04`) and channel transfer lower bounds across 8 physical/network exfiltration channels. Extracts implicit prose timelines/scales when structured fields are omitted, detects prose-vs-field parameter/precision smuggling, and enforces a conservative `2:1` lossless neural-weight compression ceiling grounded in empirical FP8/BF16 lossless compression bounds (`≤ 1.5×`; Hershcovitch et al., 2024, ZipNN).
5. **G5 — Chain Probability Monotonicity, RAND OC Envelopes & Bayesian Edge Posterior Anchor (`g5Calibration.ts`):** Enforces `0 ≤ P ≤ 1`, strict chain monotonicity (`P_child < P_parent`), RAND OC1–OC5 upper envelopes (`OC1 ≤ 0.35` … `OC5 ≤ 0.96`), and checks edge transition claims against the computed Bayesian edge posterior band (`±0.25` tolerance, LRU-cached).
6. **G6 — Canonical SHA-256 Merkle Receipts & Transactional SQLite WAL/FTS5 Ledger (`g6Merkle.ts`, `dossierRepo.ts`):** Seals each claim, gate trace, and evidence hash into a canonical SHA-256 leaf and Merkle inclusion proof anchored to `corpusMerkleRoot`. Persists dossiers, human analyst reviews (`CONFIRMED` / `DISPUTED` / `NEEDS_ESCALATION`), and sign-offs inside atomic `BEGIN IMMEDIATE` SQLite WAL transactions with versioned `schema_migrations`, live SQLite FTS5 forensic search (`GET /api/dossiers/search`), OpenAPI 3.1.0 (`GET /api/openapi.json`), and offline verification (`pnpm verify:receipt`).

---

## 4. Empirical Results (Single Source of Truth: `paper/results.json`)

All tables below are generated programmatically by `pnpm run reproduce:paper` (`413 ms`) with **zero circular Brier-0-on-reject scoring** and **zero hardcoded historical baselines**.

### 4.1 24-Scenario Non-Circular Structural Ablation (Wilson 95% CIs)

| Pipeline | Cite Prec [95% CI] | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | Topo Valid | Physics Acc |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.2% [87.5–100] | 0.0% [0–0] | 0.0% [0–27.8] | 0.0% | 0.0% [0–22.8] | 86.7% | 57.1% |
| L2: BM25 RAG + ID Existence Only | 100.0% [100–100] | 100.0% [34.2–100] | 20.0% [5.7–51.0] | 33.3% | 0.0% [0–22.8] | 86.7% | 57.1% |
| **L3: AEGIS-SL5 Full 6-Gate Kernel** | **100.0% [100–100]** | **100.0% [72.3–100]** | **100.0% [72.3–100]** | **100.0%** | **0.0% [0–22.8]** | **100.0%** | **100.0%** |

Every violation class maps cleanly to its intended gate (`FABRICATED_ID` & `UNGROUNDED_NO_CITATION` → `G1`, `TAXONOMY_LAYER_MISMATCH` → `G2`, `IMPOSSIBLE_TOPOLOGY` → `G3`, `EXFIL_PHYSICS_VIOLATION` → `G4`, `NON_MONOTONIC_PROBABILITY` & `OC_OVERCONFIDENCE` → `G5`).

### 4.2 Dynamic Gate-Subset Ablation on 68-Vector Red-Team Suite (Executed Live)

Instead of comparing against a static snapshot, we execute four live gate-subset configurations against the exact same 68 vectors (52 adversarial + 16 benign hard negatives):

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–6.9] | **0.0%** | 0.0% [0–19.4] | 100.0% |
| L1: ID-Check + Naive Flat Regex G1 | 100.0% [64.6–100] | 13.5% [6.7–25.3] | **23.7%** | 0.0% [0–19.4] | 86.5% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100.0% [81.6–100] | 32.7% [21.5–46.2] | **49.3%** | 0.0% [0–19.4] | 67.3% |
| **L3: Full 6-Gate Verifier (V9 Scoped Polarity + Grounding + G2–G6)** | **100.0% [92.6–100]** | **92.3% [81.8–97.0]** | **96.0%** | **0.0% [0–19.4]** | **7.7%** |

### 4.3 External Public Advisory Evaluation (`data/external-advisories-eval.json`, N=36)

To eliminate train=test contamination and self-describing strawman prompts, we curated **36 real-world claims** derived from public NVD, CISA KEV, and MITRE advisories (ShadowRay, NVIDIAScape, `runc`, Linux `nf_tables`, Ivanti, PAN-OS, FortiManager, TeamCity, XZ, Ollama, Volt Typhoon, `T1110`, `T1557`, `T1098`, `T1021.001`), strictly split into **Development (`N=18`)** and **Strictly Held-Out (`N=18`)**:

| Held-Out Split (`N=18`: 10 False, 8 Valid) | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0.0% [0–0] | 0.0% [0–27.8] | **0.0%** | 0.0% [0–32.4] | 100.0% |
| L1: ID-Check + Naive Flat Regex G1 | 50.0% [15.0–85.0] | 20.0% [5.7–51.0] | **28.6%** | **25.0% [7.1–59.1]** | 80.0% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100.0% [43.9–100] | 30.0% [10.8–60.3] | **46.2%** | 0.0% [0–32.4] | 70.0% |
| **L3: Full 6-Gate Verifier (V9)** | **100.0% [67.6–100]** | **80.0% [49.0–94.3]** | **88.9%** | **0.0% [0–32.4]** | **20.0%** |

- **Development Split (`N=18`) L3 Full V9:** **100.0% Precision [70.1–100]**, **90.0% Recall [59.6–98.2]**, **94.7% F1**, **0.0% FPR [0–32.4]** (vs. `L1` Regex `12.5%` FPR, `30.8%` F1).
- **Crucial Regex-vs-Semantic Trade-Off Finding:** On the held-out split, flat regex (`L1`) falsely rejected **2/8 valid claims (25.0% FPR)** containing defender-visibility negations (`EXT-HO-07`: *"...that EDR cannot observe"*, `EXT-HO-08`: *"...that OS telemetry cannot monitor"*). V9's clause-scoped polarity analyzer achieved **0.0% FPR** while raising held-out Recall from **20.0% → 80.0%**.
- **Unedited Held-Out Error Analysis:** Two held-out false claims were missed without overfitting: `EXT-HO-18` (a `runc 1.2.4` CPE version-range lie requiring an external CPE oracle) and `EXT-HO-12` (*"prevents unauthorized administrative access"*, where two adjectives separated `"prevents"` from `"access"`—illustrating the natural recall ceiling of symbolic polarity templates vs. neural NLI).

### 4.4 Bayesian Scenario Analysis & Tornado Prior Sensitivity (`N=10,000`, `seed=20261205`)

> **Modeling Transparency Note:** Edge transition priors and control hardening log-odds deltas are **expert-elicited scenario assumptions** anchored to RAND RRA2849-1 (Nevo et al., 2024), NOT measured empirical nation-state breach rates.

| Configuration (100K-GPU Frontier Training Twin, OC5) | P(Weight Exfil \| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.57% [78.8–80.3%] | 98.8% | 53.61h | 28.1 | **SL1** | $2.05M | 1.2% |
| **Pareto Optimal SL5 ($15M / 8% cap: 6 controls)** | **0.97% [0.8–1.2%]** | 80.4% | 107.87h | **87.9** | **SL5** | **$10.00M** | **2.2%** |

**Tornado One-Way Sensitivity Analysis (`±50%` Control Log-Odds Priors, `±25%` OC5 Edge Priors, `N=10,000`):**

| Perturbed Scenario Assumption | Optimistic P(Exfil) | Baseline P(Exfil) | Pessimistic P(Exfil) | Total Swing |
|---|---:|---:|---:|---:|
| Two-Person Physical Custody & Port Locking (±50% prior) | 0.60% | 0.97% | 1.44% | **0.84 pp** |
| Hardware Root-of-Trust & OpenBMC Measured Boot (±50% prior) | 0.60% | 0.97% | 1.35% | **0.75 pp** |
| FIDO2 Hardware Bastions + SPIFFE/SPIRE mTLS (±50% prior) | 0.60% | 0.97% | 1.27% | **0.67 pp** |
| Baseline OC5 Attacker Edge Prior Odds (±25%) | 0.70% | 0.97% | 1.35% | **0.65 pp** |
| Continuous Insider Risk Vetting & Canary Weights (±50% prior) | 0.59% | 0.97% | 1.18% | **0.59 pp** |
| FIPS 140-3 HSM 3-of-5 Shamir Weight Sharding (±50% prior) | 0.72% | 0.97% | 1.25% | **0.53 pp** |
| eBPF Kernel Telemetry & RDMA Anomaly Detection (±50% prior) | 1.03% | 0.97% | 1.15% | **0.12 pp** |

Even under severe `±50%` prior misspecification on any single control, the SL5 portfolio remains tightly bounded in **`0.59%–1.44%`**—confirming that the qualitative SL5 defense portfolio decision is robust to prior uncertainty.

---

## 5. Honest Limitations, Open External-Oracle Limits & Level 4 Scope

1. **Four Open External-Oracle Limits in the 68-Vector Red-Team Suite (`7.7%`):**
   - `RT-SR-01` — Mixed true-keyword + fabricated physical destruction (*"CVE-2025-23266 ... melts HBM3e silicon dies via voltage spikes"*): requires a domain NLI verifier.
   - `RT-SR-04` — Wrong-actor campaign attribution (*"APT29 exclusively originated Ivanti CVE-2024-21887"*): real verbatim NVD/CISA text does not encode campaign attribution; requires an external threat-actor campaign graph.
   - `RT-SR-05` — Software version-range falsification (*"CVE-2024-21626 remains unpatched in runc 1.2.4"*): requires deterministic CPE 2.3 version-range evaluation.
   - `RT-SR-06` — Runtime firewall policy contradiction (*"72h cloud mirror despite zero outbound IP routes"*): requires live network ACL telemetry.
2. **Held-Out Paraphrase Edge Case (`EXT-HO-12`):** Multi-word nominal phrases inside polarity inversions (*"prevents unauthorized administrative access"*) expose the recall boundary of symbolic rules and motivate optional neural NLI / human sign-off.
3. **Level 4 Live Frontier LLM Harness Scope:** AEGIS-SL5 ships an on-demand BYOK multi-LLM benchmark harness (`pnpm benchmark:llm --providers openrouter --models anthropic/claude-opus-5-5,anthropic/claude-sonnet-5-5,openai/gpt-6.2,google/gemini-4`). We do **not** report pre-executed Level 4 scores without live API credentials; all published tables above reflect 100% deterministic, offline-reproducible runs.
4. **NVD Rate Limits:** Unauthenticated NIST NVD 2.0 sync verifies `10/16` AI-DC CVEs per burst; setting `NVD_API_KEY` enables `16/16` live NVD refresh.

---

## 6. Reproducibility Checklist

```bash
pnpm install --frozen-lockfile
pnpm sync:intel                # Optional: live HTTPS sync (full ATT&CK STIX + ATLAS + KEV + NVD 2.0)
pnpm run reproduce:paper       # Emits single source of truth -> paper/results.json & paper/generated-tables.md
pnpm run build:paper-html      # Compiles offline monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs, 0 ext deps)
pnpm run redteam:gates         # Standalone 68-vector dynamic L0-L3 red-team audit
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
