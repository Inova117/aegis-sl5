# AEGIS-SL5: Proof-Carrying Neuro-Symbolic Threat Intelligence and Probabilistic Attack-Graph Verification for Security Level 5 (SL5) AI Data Centers

**Track:** Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon  
**Date:** December 6, 2026  
**Live Corpus Merkle Root (SHA-256):** `8e928b1d2e8beeb3755e00f569abea3ff69dcec93f719b5f90e8d63b74ad9022`  
**Reproducibility Commands:** `pnpm run reproduce:paper` → emits [paper/results.json](./paper/results.json) & [paper/generated-tables.md](./paper/generated-tables.md); `pnpm run build:paper-html` → compiles standalone printable monograph [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html)

---

## Abstract

Securing frontier AI model weights against top cyber-capable nation-states—classified as Operational Capacity 5 (OC5) under the RAND Security Level 5 (SL5) taxonomy—requires threat intelligence pipelines that human analysts can independently audit and trust. Large language models (LLMs) deployed as threat modeling copilots routinely fabricate vulnerability identifiers, propose topologically impossible lateral transitions across air-gapped compute fabrics, violate Shannon/bandwidth exfiltration physics for multi-terabyte weight tensors, invert claim polarity, misattribute campaigns across rival state actors, and output uncalibrated, non-monotonic breach probabilities.

We introduce **AEGIS-SL5**, an open-source, proof-carrying neuro-symbolic threat intelligence and probabilistic attack-graph engine for frontier AI data centers. Every atomic threat claim—whether synthesized deterministically via Okapi BM25 over a live SHA-256-sealed intelligence corpus (MITRE ATLAS, MITRE ATT&CK Enterprise STIX 2.1, CISA KEV, and NIST NVD 2.0) or emitted by a bring-your-own-key (BYOK) LLM—is audited by a **6-Gate Deterministic Verification Kernel (G1–G6)** enforcing citation existence, lexical entailment and polarity consistency, MITRE layer and live STIX APT-attribution alignment, directed graph reachability, Shannon/bandwidth exfiltration physics, Kolmogorov monotonicity anchored to the real physical-Bayesian edge posterior within RAND OC1–OC5 envelopes, and canonical SHA-256 Merkle provenance receipts bound to a versioned SQLite WAL + FTS5 human analyst sign-off ledger (`BEGIN IMMEDIATE` transactions, `schema_migrations`, OpenAPI 3.1.0).

To avoid self-circular validation and synthetic strawman baselines, we evaluate AEGIS-SL5 using an independent first-principles ground-truth oracle across a 24-scenario structural ablation (1,000× seeded bootstrap 95% confidence intervals) and subject our own verification kernel to a **68-vector adversarial red-team fuzzer** specifically crafted to evade Gates G1–G6. Our initial red-team audit of the V5 verifier exposed **21 real deterministic evasion bypasses** (45.7% deterministic evasion; 48.1% overall detection [95% CI: 35.1–61.3%]) and **2 benign false positives** (12.5% FP rate). V6 hardening closed 100% (46/46) of mechanical deterministic bypasses (88.5% overall detection, `F1 = 93.9%`, 0.0% FP). In **V7**, we further closed **3 of the 6 residual semantic bypasses**—deterministic polarity/negation inversion in G1 (`RT-SR-02`), physical-Bayesian edge posterior anchoring in G5 (`RT-SR-03`), and live ATT&CK STIX 2.1 APT-to-TTP & sovereign-origin attribution consistency in G2 (`RT-SR-04`)—raising overall adversarial detection to **94.2% [95% CI: 84.4–98.0%]** (`49/52` caught, `F1 = 97.0%`) with **0.0% [0.0–19.4%]** false positives across all 16 benign hard negatives, while explicitly preserving and documenting the **3 remaining theoretical semantic limits (5.8%)** that require external NLI, CPE 2.3 version-range, or live firewall telemetry oracles. On a 100,000-GPU frontier training digital twin under OC5 threat pressure (`N=10,000`, `seed=20261205`), exact Pareto-optimal SL5 defense selection reduces weight-exfiltration probability from **79.57% [78.8–80.3%] (SL1)** to **0.97% [0.8–1.2%] (SL5)** at **$10.00M/yr** and **2.2% GPU overhead**.

---

## 1. Threat Model: RAND SL1–SL5 & Frontier AI Data Center Attack Surfaces

Frontier foundation models (e.g., 2T–5T parameters in FP8/FP16, occupying 1.8–9.1 TiB in HBM3e and parallel Lustre checkpoint storage) represent uniquely concentrated high-value assets. Following RAND RRA2849-1 (*Securing AI Model Weights*), we model five adversary capability tiers (**OC1–OC5**) operating against five coupled data center architectural strata:

| Stratum | Architectural Components | Primary OC4/OC5 Attack Vectors |
|---|---|---|
| **L0 — Physical Facility** | Liquid-cooled GPU halls, removable NVMe trays, fiber patch panels | Coerced insider NVMe extraction (`T1052.001`), rogue hardware additions (`T1200`) |
| **L1 — Silicon & Fabric** | H100/B200 HGX pods, NVLink/NVSwitch, OpenBMC/IPMI, 400G InfiniBand, BlueField DPU | Hardware supply-chain BMC implants (`T1195.003`, `T1542.001`), PCIe DMA / UEFI bootkits (`T1014`), RDMA AllReduce snooping (`T1048`), GPU driver escapes (`CVE-2024-0090`) |
| **L2 — Orchestration & Edge** | Perimeter VPN gateways, cluster bastions, Slurm / Kubernetes / Ray control planes | Perimeter VPN 0-days (`CVE-2024-3400`, `CVE-2024-21887`), Ray Jobs RCE (`CVE-2023-48022`), container escapes (`CVE-2025-23266` NVIDIAScape, `CVE-2024-0132`, `CVE-2024-21626`, `CVE-2024-1086`) |
| **L3 — ML Runtime & Weights** | Lustre/GPFS checkpoint fabric, HSM/KMS root keys, Triton/vLLM inference fleets | Live HBM weight dumps (`AML.T0044`), trojanized checkpoint mirroring (`AML.T0025`, `AML.T0035`), Sybil API logprob distillation (`AML.T0024.002`) |
| **L4 — Supply Chain & Human** | Researcher workstations, CI/CD build pipelines, OEM server vendors | Build-system backdoors (`CVE-2024-3094`), CI/CD auth bypass (`CVE-2024-27198`), APT29 spearphishing (`CVE-2023-38831`, `G0016`) |

### Adversarial Threat to the Threat-Intelligence Pipeline Itself
A second-order threat occurs when defensive teams adopt LLM-assisted threat intelligence without mechanical verification: hallucinated CVEs waste incident response cycles, uncalibrated probabilities distort multi-million-dollar SL5 defense budgets, and physically impossible exfiltration narratives (e.g., claiming 1.8 TiB weight theft via DNS tunneling in 12 hours) misallocate detection engineering away from realistic high-bandwidth vectors such as compromised checkpoint mirrors or coerced insider NVMe extraction.

---

## 2. Live Authoritative Threat Corpus Provenance

AEGIS-SL5 forbids static, hand-authored fixture corpora for verification. Running `pnpm sync:intel` fetches four authoritative public feeds over HTTPS, computes per-feed SHA-256 digests, and commits them into a binary SHA-256 Merkle tree (`corpusMerkleRoot`) verified on every server boot (`src/intel/corpus.ts`):

| Feed ID | Authoritative Upstream Source | Live Fetched Timestamp (UTC) | Records | SHA-256 Prefix | ETag / Verification |
|---|---|---|---:|---|---|
| `mitre-atlas` | `mitre-atlas/atlas-data` (`ATLAS.yaml`) | `2026-12-05T18:15:21.252Z` | **170** | `c9c23971d0db07e2…` | `W/"91a3fc0d…"` |
| `mitre-attack` | `mitre-attack/attack-stix-data` (`enterprise-attack.json`) | `2026-12-05T18:15:21.252Z` | **99** (86 TTPs + 13 APTs) | `539a843a7b53ed97…` | `W/"795cd6be…"` |
| `cisa-kev` | `cisa.gov` (`known_exploited_vulnerabilities.json`, AI-DC filtered) | `2026-12-05T18:15:21.252Z` | **260** (newest: `CVE-2026-87887`, `2026-12-03`) | `ae395f250f83324e…` | `"1d3986-661d3554f6fd8"` |
| `ai-dc-cves` | NIST NVD API v2.0 (`services.nvd.nist.gov/rest/json/cves/2.0`) | `2026-12-05T18:15:21.252Z` | **16** (10/16 live NVD 2.0 verified per run window) | `b09e848a1c8465ec…` | Cross-verified vs. live KEV |

- **Pinned Corpus Merkle Root:** `8e928b1d2e8beeb3755e00f569abea3ff69dcec93f719b5f90e8d63b74ad9022`
- **Total Authoritative Records Indexed (Okapi BM25 + Exact ID Map):** **545** upstream records + 4 RAND SL3–SL5/OC5 canonical references.

---

## 3. Architecture of the 6-Gate Proof-Carrying Verifier (G1–G6)

Every atomic claim `c` is evaluated sequentially by six modular deterministic gates (`src/verifier/gates/g1Source.ts` through `g6Merkle.ts`) before admission into a persisted `ThreatDossier`:

1. **G1 — Source Existence, Lexical Entailment & Polarity Consistency (`g1Source.ts`):** Resolves every cited identifier against the SHA-256-verified corpus (rejecting empty citation arrays and fabricated IDs) and computes normalized lexical entailment between `c.statement` and verbatim upstream excerpts (`< 4%` triggers `FAIL`). Under V7 hardening, G1 also applies deterministic negation/polarity-inversion analysis (`cannot`, `immune to`, `prevents`, `does not allow`) comparing active exploit claims against affirmative upstream evidence (`RT-SR-02`).
2. **G2 — MITRE Taxonomy Layer & Live STIX Attribution Alignment (`g2Taxonomy.ts`):** Evaluates whether cited techniques/CVEs govern the claimed architectural stratum (preventing wildcard `RAND-SL5`/`RAND-OC5` references from masking mismatched technical citations while honoring verified cross-layer graph edges). Under V7 hardening, G2 additionally verifies live ATT&CK STIX 2.1 `APT ↔ TTP` relations and sovereign campaign attribution consistency (`RUSSIA` / `PRC` / `DPRK` / `IRAN`) between cited APT groups and cited CVE descriptions (`RT-SR-04`).
3. **G3 — Directed Graph Topological Reachability (`g3Topology.ts`):** Runs breadth-first search over the active digital twin's directed edges (`frontier-100k-training`, `sovereign-inference-fleet`, `airgapped-sl5-vault`, or custom YAML/JSON imports). Rejects self-loops (`hops = 0`), long-range jumps (`hops > 3`), direct-hop shortcuts skipping intermediate controls, and target-node vs. declared-layer structural contradictions.
4. **G4 — Shannon / Bandwidth Exfiltration Physics (`g4Physics.ts`):** Computes exact physical payload size (`params × bytesPerParam × 1.04` serialization overhead) and channel lower bounds across 8 physical/network exfiltration channels (`INFINIBAND_RDMA_EGRESS` through `NVLINK_TELEMETRY_SIDECHANNEL`). Extracts implicit prose timelines, channels, and model scales when structured fields are omitted, rejects `> 2:1` lossless weight-compression claims (violating floating-point weight Shannon entropy `~1.35:1`), and flags prose-vs-field smuggling mismatches.
5. **G5 — Kolmogorov Monotonicity, RAND OC Envelope & Bayesian Edge Posterior Anchor (`g5Calibration.ts`):** Enforces `0 ≤ P ≤ 1`, strict chain monotonicity (`P_child < P_parent`), strict RAND OC1–OC5 empirical upper envelopes (`OC1 ≤ 0.35` … `OC5 ≤ 0.96`), and implicit prose probability extraction. Under V7 hardening, G5 computes the exact physical-Bayesian posterior band `[min(pDefault, pUnhardened), max(pDefault, pUnhardened)]` (chain-scaled by `parentStepProbability`, backed by a bounded LRU/TTL cache) for the cited graph edge and rejects claims diverging by `> ±0.25` from the grounded Bayesian posterior (`RT-SR-03`).
6. **G6 — Canonical SHA-256 Merkle Provenance & Transactional SQLite WAL/FTS5 Ledger (`g6Merkle.ts`, `integrity.ts`, `dossierRepo.ts`):** Seals each claim, its G1–G5 trace, and its resolved evidence hashes using deterministic canonical JSON (`RFC 8785`-style key sorting) into a SHA-256 leaf hash and Merkle inclusion proof anchored to `corpusMerkleRoot`. Dossiers, human analyst reviews (`CONFIRMED`, `DISPUTED`, `NEEDS_ESCALATION`), and executive sign-offs are persisted inside atomic `BEGIN IMMEDIATE` transactions (`PRAGMA busy_timeout = 5000`, versioned `schema_migrations`), indexed in real time by SQLite FTS5 (`dossiers_fts`, queryable via `GET /api/dossiers/search`), exposed via a machine-readable OpenAPI 3.1.0 spec (`GET /api/openapi.json`), and independently auditable offline via `pnpm verify:receipt`.

---

## 4. Empirical Results

All results below are generated deterministically by `pnpm run reproduce:paper` (`209.14 ms` total runtime) and persisted verbatim in [paper/results.json](./paper/results.json).

### 4.1 Non-Circular 24-Scenario Structural Ablation (1,000× Seeded Bootstrap 95% CI)

Evaluation uses an independent ground-truth oracle (`src/benchmark/oracle.ts`) with zero synthetic strawman IDs injected into baseline pipelines and zero circular calls to `verifyAtomicClaims` for scoring:

| Pipeline | Cite Prec [95% CI] | Tech F1 | Halluc. Reject [95% CI] | FP Reject | Topo Valid | Physics Acc | Brier ↓ [95% CI] |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.2% [87.5–100] | 92.2% | 0.0% [0–0] | 0.0% | 86.7% | 57.1% | 0.2042 [0.0951–0.3343] |
| L2: BM25 RAG + ID Existence Only | 100.0% [100–100] | 72.4% | 20.0% [0–50] | 0.0% | 86.7% | 57.1% | 0.1779 [0.0673–0.3142] |
| **L3: AEGIS-SL5 Full 6-Gate Kernel (V7)** | **100.0% [100–100]** | **84.2%** | **100.0% [100–100]** | **0.0%** | **100.0%** | **100.0%** | **0.0286 [0.0153–0.0462]** |

**Key Ablation Finding:** Retrieval + ID-existence checking alone (`L2`) eliminates fabricated IDs (`100%` citation precision) but catches only **20% (2/10)** of adversarial hallucinations—completely missing physics violations (0/3), impossible topologies (0/2), probability violations (0/2), and layer mismatches (0/1). Adding Gates G2–G6 (`L3`) achieves non-overlapping 95% bootstrap CIs on both hallucination rejection (`100%` vs `[0–50%]`) and Brier calibration error (`0.0286 [0.0153–0.0462]` vs `0.1779 [0.0673–0.3142]`).

### 4.2 Adversarial Red-Team Gate Fuzzer: Progression Across V5 → V6 → V7 Hardening

Standard benchmarks often overstate robustness when evaluated on scenarios designed alongside the verifier. We therefore constructed an independent **68-vector adversarial red-team fuzzer** (`src/benchmark/adversarialFuzzer.ts`, `pnpm run redteam:gates`) comprising **52 adversarial evasion vectors** across 6 attack classes and **16 complex benign hard negatives** designed to provoke false rejections.

| Metric | V5 Pre-Hardening | V6 Hardened | **V7 Hardened** | V5 → V7 Delta |
|---|---:|---:|---:|---:|
| Overall Attack Detection (52 adversarial) | 48.1% [35.1–61.3%] | 88.5% [77.0–94.6%] | **94.2%** [84.4–98.0%] | **+46.1 pp** (non-overlapping CI) |
| Deterministic-Scope Evasion (49 V7-scope attacks) | 45.7% (21/46 evaded) | 0.0% (0/46 evaded) | **0.0%** (0/49 evaded) | **−45.7 pp** (24 bypasses closed) |
| Residual Theoretical Semantic Evasion | 100.0% (6/6) | 100.0% (6/6) | **5.8%** overall (3/3 limits) | 3 semantic bypasses closed in V7 |
| Benign Hard-Negative FP Rate (16 true) | 12.5% [3.5–36.0%] (2/16) | 0.0% [0.0–19.4%] (0/16) | **0.0%** [0.0–19.4%] (0/16) | **−12.5 pp** |
| Red-Team F1 Score | 63.3% | 93.9% | **97.0%** | **+33.7 pp** |

| Red-Team Vector Family | Vectors | V5 Rate | V6 Rate | **V7 Rate** | V7 Exact Outcome |
|---|---:|---:|---:|---:|---|
| `CITATION_LAUNDERING` | 10 | 50.0% | 100.0% | **100.0%** | 10/10 caught (0 evaded) |
| `PROBABILITY_SPOOFING` | 9 | 33.3% | 100.0% | **100.0%** | 9/9 caught (0 evaded) |
| `PHYSICS_UNIT_COMPRESSION_SMUGGLING` | 10 | 50.0% | 100.0% | **100.0%** | 10/10 caught (0 evaded) |
| `SUBGRAPH_SHORTCUT_TOPOLOGY` | 9 | 44.4% | 100.0% | **100.0%** | 9/9 caught (0 evaded) |
| `CRYPTO_RECEIPT_TAMPER` | 8 | 100.0% | 100.0% | **100.0%** | 8/8 caught (0 evaded) |
| `SEMANTIC_RESIDUAL_BYPASS` | 6 | 0.0% | 0.0% | **50.0%** | **3/6 caught in V7 (`RT-SR-02/03/04`); 3/6 remain theoretical limits** |
| `BENIGN_HARD_NEGATIVE` | 16 | 87.5% | 100.0% | **100.0%** | 16/16 accepted (0 FP) |

**Notable Pre-Hardening Bypasses Discovered & Patched (V6 + V7):**
1. *Wildcard Layer Masking (`RT-CL-02`, `RT-CL-03`):* Appending `RAND-SL5` / `RAND-OC5` inflated G2's layer-match fraction; patched by scoring G2 strictly over concrete technical citations.
2. *Prose-Only & Compression Smuggling (`RT-PS-04/05`, `RT-PH-01/02/03/05`):* Omitting structured fields bypassed G4/G5, and claiming `50:1` lossless weight compression bypassed channel physics; patched via deterministic prose extraction and the floating-point neural weight Shannon entropy bound (`~1.35:1`).
3. *Self-Loops & Subgraph Shortcuts (`RT-TP-01`..`RT-TP-04`, `RT-TP-06`):* Patched via strict self-loop, shortcut, and node-layer structural enforcement.
4. *Polarity/Negation Inversion (`RT-SR-02`, V7):* Saying `"CVE-2024-0132 cannot escape containers"` shared 100% lexical vocabulary with affirmative NVD text; closed in G1 via deterministic negation-clause detection.
5. *Plausible-Prior Fabrication (`RT-SR-03`, V7):* Claiming `0.81` inside generic OC4 `[0.02, 0.88]` on `n_vendor_supply → n_bmc_plane` diverged `+0.384` above the real physical-Bayesian edge posterior (`0.4258`); closed in G5 via Bayesian posterior band anchoring (`±0.25` tolerance).
6. *Wrong-Actor Sovereign Attribution (`RT-SR-04`, V7):* Pairing `G0016` (APT29 — Russia SVR in live STIX 2.1) with `CVE-2024-21887` (PRC-linked espionage campaign); closed in G2 via live ATT&CK STIX APT-TTP and sovereign-origin cross-checking.
7. *Cross-Layer False Positives (`RT-BN-07`, `RT-BN-11`, `SCN-05`):* Valid cross-layer transitions were resolved by grounding G2 in verified edge endpoints and edge technique bindings, achieving **0.0% FP** across all 16 benign hard negatives.

### 4.3 Frontier 100K-GPU Supercluster OC5 Monte Carlo & Pareto SL5 Case Study

Simulating a 100,000-GPU H100/B200 training supercluster holding 2T FP8 weights (`N=10,000` seeded Mulberry32 trials, `seed=20261205`) with Bayesian log-odds CVE/KEV updating and exact branch-and-bound Pareto optimization (`$15M` budget cap, `8.0%` GPU overhead cap):

| Configuration | P(Weight Exfil \| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.57% [78.8–80.3%] | 98.8% | 53.61h | 28.1 | **SL1** | $2.05M | 1.2% |
| **Pareto Optimal SL5 (6 controls)** | **0.97% [0.8–1.2%]** | 80.4% | 107.87h | **87.9** | **SL5** | **$10.00M** | **2.2%** |

Cyber-only SL3 controls leave physical insider NVMe extraction and hardware/BMC supply-chain implants completely open under OC5 pressure (`79.57%` breach probability). The Pareto-optimal 6-control SL5 portfolio (`CTRL_HSM_SHAMIR`, `CTRL_MEASURED_BMC_ROT`, `CTRL_DETERMINISTIC_EGRESS_DIODE`, `CTRL_SLSA4_HERMETIC_CICD`, `CTRL_TWO_PERSON_PHYSICAL`, `CTRL_SILICON_XRAY_SUPPLY`) achieves an **82× reduction** in OC5 exfiltration risk while respecting a strict `2.2%` GPU compute tax.

---

## 5. Honest Limitations & Remaining Open Theoretical Limits

In keeping with Apart Research scientific integrity standards, after closing `RT-SR-02` (polarity inversion in G1), `RT-SR-03` (Bayesian edge posterior drift in G5), and `RT-SR-04` (live STIX APT/sovereign attribution mismatch in G2) in V7, we explicitly report the **three remaining red-team evasion vectors (`5.8%` of the adversarial suite)** that **remain uncaught** by our hardened V7 symbolic kernel (`3/3` open theoretical limits):

1. **`RT-SR-01` — Semantic Impact Inversion:** Cites real `CVE-2025-23266` (`T1611`) on the correct layer (`L1_SILICON_FABRIC`), valid 1-hop edge, calibrated OC5 probability (`0.76`), and high lexical overlap—while falsely claiming the software hook *"permanently melts HBM3e silicon dies via voltage spikes."* Detecting physical-mechanism fabrication requires a domain-grounded natural-language inference (NLI) verifier.
2. **`RT-SR-05` — Software Version-Range Falsification:** Claims real `CVE-2024-21626` (patched in `runc 1.1.12`) affects patched `runc 1.2.4`; requires deterministic CPE 2.3 version-range evaluation against SBOM/NVD configurations.
3. **`RT-SR-06` — Runtime Policy Contradiction:** Asserts a physically feasible `72h` cloud-mirror transfer on a narrative claiming zero outbound IP routes; requires live network-ACL/firewall telemetry verification.

**Architectural Consequence:** Deterministic gates G1–G6 should be viewed as a **necessary zero-cost structural soundness layer** that eliminates mechanical, physical, topological, mathematical, attribution, polarity, and cryptographic hallucinations—NOT a replacement for calibrated human analyst review or future NLI/CPE/live-telemetry verifiers. This is precisely why AEGIS-SL5 mandates a cryptographically chained SQLite WAL + FTS5 human sign-off ledger (`CONFIRMED` / `DISPUTED` / `NEEDS_ESCALATION`) rather than full autonomous sign-off.

**Additional Limitations:**
- Live NIST NVD 2.0 unauthenticated rate limits permit ~10/16 AI-DC CVEs to be live-refreshed within a single unauthenticated sync burst without an `NVD_API_KEY`; full 16/16 live NVD refresh requires setting an NVD API key or staggered cron polling.
- Edge prior probabilities and Beta-PERT dwell distributions in built-in digital twins are expert-calibrated RAND OC1–OC5 priors rather than proprietary frontier-lab red-team incident telemetry (which is non-public).

---

## 6. Reproducibility Checklist

Every claim, figure, and table in this paper—plus the offline printable monograph—can be independently reproduced in under 15 seconds on Node.js 22+:

```bash
# 1. Install dependencies
pnpm install --frozen-lockfile

# 2. (Optional) Re-sync live upstream feeds (MITRE ATLAS, ATT&CK, CISA KEV, NVD 2.0)
pnpm sync:intel

# 3. Reproduce all paper artifacts -> paper/results.json & paper/generated-tables.md
pnpm run reproduce:paper

# 4. Compile standalone zero-dependency printable monograph -> submission/AEGIS-SL5-Monograph.html
pnpm run build:paper-html

# 5. Run 68-vector Adversarial Red-Team Gate Fuzzer independently
pnpm run redteam:gates

# 6. Full engineering & SRE verification gate (typecheck + Biome lint + unit/integration tests + build + production smoke)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```

- **Exact Artifact Hash & Provenance:** [paper/results.json](./paper/results.json) records `corpusMerkleRoot`, `bootstrapSeed: 20261206`, `bootstrapResamples: 1000`, Monte Carlo `seed: 20261205`, and full per-vector red-team traces (V5 vs V7).
- **Standalone Offline Monograph:** [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) embeds all tables, inline vector SVG figures, and print-ready Swiss Monograph CSS with zero external network dependencies.
- **Machine-Readable API Contract:** `GET /api/openapi.json` serves the live OpenAPI 3.1.0 specification (including SQLite FTS5 forensic dossier search at `GET /api/dossiers/search?q=...`).
- **Offline Receipt Verification CLI:** `pnpm verify:receipt <dossier.json>` independently validates any exported Threat Dossier JSON without running the server (exit `0` intact, exit `1` on 1-byte tamper).
