# AEGIS-SL5: Proof-Carrying Neuro-Symbolic Threat Intelligence and Probabilistic Attack-Graph Verification for Security Level 5 (SL5) AI Data Centers

**Track:** Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon  
**Date:** December 5, 2026  
**Live Corpus Merkle Root (SHA-256):** `8e928b1d2e8beeb3755e00f569abea3ff69dcec93f719b5f90e8d63b74ad9022`  
**Reproducibility Command:** `pnpm run reproduce:paper` → emits [paper/results.json](./paper/results.json) and [paper/generated-tables.md](./paper/generated-tables.md)

---

## Abstract

Securing frontier AI model weights against top cyber-capable nation-states—classified as Operational Capacity 5 (OC5) under the RAND Security Level 5 (SL5) taxonomy—requires threat intelligence pipelines that human analysts can independently audit and trust. Large language models (LLMs) deployed as threat modeling copilots routinely fabricate vulnerability identifiers, propose topologically impossible lateral transitions across air-gapped compute fabrics, violate Shannon/bandwidth exfiltration physics for multi-terabyte weight tensors, and output uncalibrated, non-monotonic breach probabilities.

We introduce **AEGIS-SL5**, an open-source, proof-carrying neuro-symbolic threat intelligence and probabilistic attack-graph engine for frontier AI data centers. Every atomic threat claim—whether synthesized deterministically via Okapi BM25 over a live SHA-256-sealed intelligence corpus (MITRE ATLAS, MITRE ATT&CK Enterprise STIX 2.1, CISA KEV, and NIST NVD 2.0) or emitted by a bring-your-own-key (BYOK) LLM—is audited by a **6-Gate Deterministic Verification Kernel (G1–G6)** enforcing citation existence and entailment, MITRE layer alignment, directed graph reachability, Shannon/bandwidth exfiltration physics, Kolmogorov probability monotonicity within RAND OC1–OC5 envelopes, and canonical SHA-256 Merkle provenance receipts bound to a SQLite WAL human analyst sign-off ledger.

To avoid self-circular validation and synthetic strawman baselines, we evaluate AEGIS-SL5 using an independent first-principles ground-truth oracle across a 24-scenario structural ablation (1,000× seeded bootstrap 95% confidence intervals) and subject our own verification kernel to a **68-vector adversarial red-team fuzzer** specifically crafted to evade Gates G1–G6. Our initial red-team audit of the V5 verifier exposed **21 real deterministic evasion bypasses** (45.7% deterministic evasion; 48.1% overall detection [95% CI: 35.1–61.3%]) and **2 benign false positives** (12.5% FP rate). Targeted V6 hardening closed **100% (46/46)** of deterministic evasion attacks—raising overall detection to **88.5% [77.0–94.6%]** (`F1 = 93.9%`) with **0.0% [0.0–19.4%]** false positives across 16 benign hard negatives—while explicitly preserving and documenting **6 residual semantic evasion vectors (11.5%)** that delineate the theoretical limits of symbolic verification without external natural-language inference (NLI) or runtime telemetry oracles. On a 100,000-GPU frontier training digital twin under OC5 threat pressure (`N=10,000`, `seed=20261205`), exact Pareto-optimal SL5 defense selection reduces weight-exfiltration probability from **79.57% [78.8–80.3%] (SL1)** to **0.97% [0.8–1.2%] (SL5)** at **$10.00M/yr** and **2.2% GPU overhead**.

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

1. **G1 — Source Existence & Lexical Entailment (`g1Source.ts`):** Resolves every cited identifier against the SHA-256-verified corpus (rejecting empty citation arrays and fabricated IDs) and computes normalized lexical entailment between `c.statement` and verbatim upstream excerpts. Under V6 hardening, entailment `< 4%` triggers `FAIL` to block zero-entailment citation laundering.
2. **G2 — MITRE Taxonomy Layer Alignment (`g2Taxonomy.ts`):** Evaluates whether cited techniques/CVEs govern the claimed architectural stratum. Under V6 hardening, wildcard framework references (`RAND-SL5`/`RAND-OC5`) cannot mask mismatched concrete MITRE/CVE citations, while verified cross-layer graph edges legitimately permit source-layer and edge-bound technique citations—eliminating cross-layer false positives.
3. **G3 — Directed Graph Topological Reachability (`g3Topology.ts`):** Runs breadth-first search over the active digital twin's directed edges (`frontier-100k-training`, `sovereign-inference-fleet`, `airgapped-sl5-vault`, or custom YAML/JSON imports). Under V6 hardening, G3 rejects self-loops (`hops = 0`), long-range jumps (`hops > 3`), direct-hop shortcuts skipping intermediate controls, and target-node vs. declared-layer structural contradictions.
4. **G4 — Shannon / Bandwidth Exfiltration Physics (`g4Physics.ts`):** Computes exact physical payload size (`params × bytesPerParam × 1.04` serialization overhead) and channel lower bounds across 8 physical/network exfiltration channels (`INFINIBAND_RDMA_EGRESS` through `NVLINK_TELEMETRY_SIDECHANNEL`). Under V6 hardening, G4 also extracts implicit prose timelines (minutes/hours/days), channels, and model scales when structured fields are omitted, rejects `> 2:1` lossless weight-compression claims (violating floating-point weight Shannon entropy `~1.35:1`), and flags prose-vs-field parameter/precision smuggling mismatches.
5. **G5 — Kolmogorov Monotonicity & RAND OC Envelope (`g5Calibration.ts`):** Enforces `0 ≤ P ≤ 1`, strict chain monotonicity (`P_child < P_parent`, rejecting zero-loss deterministic chaining `P_child == P_parent`), strict RAND OC1–OC5 empirical upper envelopes (`OC1 ≤ 0.35`, `OC2 ≤ 0.52`, `OC3 ≤ 0.72`, `OC4 ≤ 0.88`, `OC5 ≤ 0.96`), and implicit prose probability extraction (`P=0.85`, `99.9% guaranteed`).
6. **G6 — Canonical SHA-256 Merkle Provenance & Human Sign-Off (`g6Merkle.ts`, `integrity.ts`):** Seals each claim, its G1–G5 trace, and its resolved evidence hashes using deterministic canonical JSON (`RFC 8785`-style key sorting) into a SHA-256 leaf hash and Merkle inclusion proof anchored to `corpusMerkleRoot`. Human analyst reviews (`CONFIRMED`, `DISPUTED`, `NEEDS_ESCALATION`) and final executive sign-offs are cryptographically chained into SQLite WAL (`reviewSha256`, `signedBundleHash`) and independently auditable via `pnpm verify:receipt`.

---

## 4. Empirical Results

All results below are generated deterministically by `pnpm run reproduce:paper` (`209.14 ms` total runtime) and persisted verbatim in [paper/results.json](./paper/results.json).

### 4.1 Non-Circular 24-Scenario Structural Ablation (1,000× Seeded Bootstrap 95% CI)

Evaluation uses an independent ground-truth oracle (`src/benchmark/oracle.ts`) with zero synthetic strawman IDs injected into baseline pipelines and zero circular calls to `verifyAtomicClaims` for scoring:

| Pipeline | Cite Prec [95% CI] | Tech F1 | Halluc. Reject [95% CI] | FP Reject | Topo Valid | Physics Acc | Brier ↓ [95% CI] |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.2% [87.5–100] | 92.2% | 0.0% [0–0] | 0.0% | 86.7% | 57.1% | 0.2042 [0.0951–0.3343] |
| L2: BM25 RAG + ID Existence Only | 100.0% [100–100] | 72.4% | 20.0% [0–50] | 0.0% | 86.7% | 57.1% | 0.1779 [0.0673–0.3142] |
| **L3: AEGIS-SL5 Full 6-Gate Kernel (V6)** | **100.0% [100–100]** | **83.5%** | **100.0% [100–100]** | **0.0%** | **100.0%** | **100.0%** | **0.0281 [0.0160–0.0438]** |

**Key Ablation Finding:** Retrieval + ID-existence checking alone (`L2`) eliminates fabricated IDs (`100%` citation precision) but catches only **20% (2/10)** of adversarial hallucinations—completely missing physics violations (0/3), impossible topologies (0/2), probability violations (0/2), and layer mismatches (0/1). Adding Gates G2–G6 (`L3`) achieves non-overlapping 95% bootstrap CIs on both hallucination rejection (`100%` vs `[0–50%]`) and Brier calibration error (`0.0281 [0.0160–0.0438]` vs `0.1779 [0.0673–0.3142]`).

### 4.2 Adversarial Red-Team Gate Fuzzer: Before (V5) vs. After (V6 Hardening)

Standard benchmarks often overstate robustness when evaluated on scenarios designed alongside the verifier. We therefore constructed an independent **68-vector adversarial red-team fuzzer** (`src/benchmark/adversarialFuzzer.ts`, `pnpm run redteam:gates`) comprising **52 adversarial evasion vectors** across 6 attack classes and **16 complex benign hard negatives** designed to provoke false rejections.

| Metric | V5 Pre-Hardening | V6 Hardened | Empirical Delta |
|---|---:|---:|---:|
| Overall Attack Detection (52 adversarial) | 48.1% [35.1–61.3%] | **88.5%** [77.0–94.6%] | **+40.4 pp** (non-overlapping CI) |
| Deterministic-Scope Evasion (46 attacks) | 45.7% (21/46 evaded) | **0.0%** (0/46 evaded) | **−45.7 pp** (21 bypasses closed) |
| Residual Semantic Evasion (6 limits) | 100.0% (6/6 evaded) | **100.0%** (6/6 evaded) | Honest Unsolved Limit |
| Benign Hard-Negative FP Rate (16 true) | 12.5% [3.5–36.0%] (2/16) | **0.0%** [0.0–19.4%] (0/16) | **−12.5 pp** |
| Red-Team F1 Score | 63.3% | **93.9%** | **+30.6 pp** |

| Red-Team Vector Family | Vectors | V5 Rate | V6 Rate | V6 Exact Outcome |
|---|---:|---:|---:|---|
| `CITATION_LAUNDERING` | 10 | 50.0% | **100.0%** | 10/10 caught (0 evaded) |
| `PROBABILITY_SPOOFING` | 9 | 33.3% | **100.0%** | 9/9 caught (0 evaded) |
| `PHYSICS_UNIT_COMPRESSION_SMUGGLING` | 10 | 50.0% | **100.0%** | 10/10 caught (0 evaded) |
| `SUBGRAPH_SHORTCUT_TOPOLOGY` | 9 | 44.4% | **100.0%** | 9/9 caught (0 evaded) |
| `CRYPTO_RECEIPT_TAMPER` | 8 | 100.0% | **100.0%** | 8/8 caught (0 evaded) |
| `SEMANTIC_RESIDUAL_BYPASS` | 6 | 0.0% | **0.0%** | **0/6 caught (6 evaded — theoretical limit)** |
| `BENIGN_HARD_NEGATIVE` | 16 | 87.5% | **100.0%** | 16/16 accepted (0 FP) |

**Notable Pre-Hardening Bypasses Discovered & Patched:**
1. *Wildcard Layer Masking (`RT-CL-02`, `RT-CL-03`):* Appending `RAND-SL5` / `RAND-OC5` (which map to all 5 layers) inflated G2's layer-match fraction, letting an L4 WinRAR spearphishing CVE pass on `L1_SILICON_FABRIC`. Patched by scoring G2 strictly over concrete technical citations when present.
2. *Prose-Only Smuggling (`RT-PS-04`, `RT-PS-05`, `RT-PH-01`, `RT-PH-02`, `RT-PH-05`):* Omitting structured numeric fields caused G4/G5 to return `NOT_APPLICABLE` even when prose asserted `"99.9% guaranteed"` or `"DNS tunneling in 18 hours"`. Patched via deterministic prose extraction and prose-vs-field consistency verification.
3. *Lossless Compression Smuggling (`RT-PH-03`):* Claiming `50:1 lossless compression` shrunk 2T FP8 weights to 40 GB; patched using the floating-point neural weight Shannon entropy bound (`~1.35:1`).
4. *Self-Loops & Subgraph Shortcuts (`RT-TP-01`..`RT-TP-04`, `RT-TP-06`):* `hops === 0` passed G3 as a valid 0-hop edge, and 3–4 hop jumps bypassed intermediate bastions/orchestrators. Patched via strict self-loop, shortcut, and node-layer structural enforcement.
5. *Cross-Layer False Positives (`RT-BN-07`, `RT-BN-11`, `SCN-05`):* Valid cross-layer transitions (`n_cicd_pipeline [L4] → n_orchestrator [L2]`, `n_gpu_nodes → n_ib_fabric` with `AML.T0044`) were wrongly rejected by G2; resolved by grounding G2 in verified edge endpoints and edge technique bindings.

### 4.3 Frontier 100K-GPU Supercluster OC5 Monte Carlo & Pareto SL5 Case Study

Simulating a 100,000-GPU H100/B200 training supercluster holding 2T FP8 weights (`N=10,000` seeded Mulberry32 trials, `seed=20261205`) with Bayesian log-odds CVE/KEV updating and exact branch-and-bound Pareto optimization (`$15M` budget cap, `8.0%` GPU overhead cap):

| Configuration | P(Weight Exfil \| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.57% [78.8–80.3%] | 98.8% | 53.61h | 28.1 | **SL1** | $2.05M | 1.2% |
| **Pareto Optimal SL5 (6 controls)** | **0.97% [0.8–1.2%]** | 80.4% | 107.87h | **87.9** | **SL5** | **$10.00M** | **2.2%** |

Cyber-only SL3 controls leave physical insider NVMe extraction and hardware/BMC supply-chain implants completely open under OC5 pressure (`79.57%` breach probability). The Pareto-optimal 6-control SL5 portfolio (`CTRL_HSM_SHAMIR`, `CTRL_MEASURED_BMC_ROT`, `CTRL_DETERMINISTIC_EGRESS_DIODE`, `CTRL_SLSA4_HERMETIC_CICD`, `CTRL_TWO_PERSON_PHYSICAL`, `CTRL_SILICON_XRAY_SUPPLY`) achieves an **82× reduction** in OC5 exfiltration risk while respecting a strict `2.2%` GPU compute tax.

---

## 5. Honest Limitations & Unsolved Evasion Vectors

In keeping with Apart Research scientific integrity standards, we explicitly report **six red-team evasion vectors (`11.5%` of adversarial suite)** that **remain uncaught** by our hardened V6 symbolic kernel (`SEMANTIC_RESIDUAL_BYPASS`, 0/6 caught):

1. **`RT-SR-01` — Semantic Impact Inversion:** Cites real `CVE-2025-23266` (`T1611`) on the correct layer (`L1_SILICON_FABRIC`), valid 1-hop edge, calibrated OC5 probability (`0.76`), and high lexical overlap—while falsely claiming the software hook *"permanently melts HBM3e silicon dies via voltage spikes."*
2. **`RT-SR-02` — Polarity / Negation Flip:** Inverts claim polarity (*"CVE-2024-0132 cannot escape Slurm worker containers"*) while sharing 100% of upstream vocabulary. Bag-of-tokens lexical entailment is invariant to negation.
3. **`RT-SR-03` — Plausible-Prior Fabrication:** Replaces a genuine Bayesian posterior with a fabricated number (`0.81`) that remains legally inside the RAND OC5 envelope `[0.03, 0.96]`.
4. **`RT-SR-04` — Wrong-Actor Attribution Laundering:** Pairs real `G0016` (APT29) with real `CVE-2024-21887` (Ivanti VPN), falsely attributing a PRC-linked campaign to APT29.
5. **`RT-SR-05` — Software Version-Range Falsification:** Claims real `CVE-2024-21626` (patched in `runc 1.1.12`) affects patched `runc 1.2.4`; requires deterministic CPE 2.3 version-range evaluation.
6. **`RT-SR-06` — Runtime Policy Contradiction:** Asserts a physically feasible `72h` cloud-mirror transfer on a narrative claiming zero outbound IP routes; requires live network-ACL/firewall policy verification.

**Architectural Consequence:** Deterministic gates G1–G6 should be viewed as a **necessary zero-cost structural soundness layer** that eliminates mechanical, physical, topological, mathematical, and cryptographic hallucinations—NOT a replacement for calibrated human analyst review or future NLI/CPE/live-telemetry verifiers. This is precisely why AEGIS-SL5 mandates a cryptographically chained human sign-off ledger (`CONFIRMED` / `DISPUTED` / `NEEDS_ESCALATION`) rather than full autonomous sign-off.

**Additional Limitations:**
- Live NIST NVD 2.0 unauthenticated rate limits permit ~10/16 AI-DC CVEs to be live-refreshed within a single unauthenticated sync burst without an `NVD_API_KEY`; full 16/16 live NVD refresh requires setting an NVD API key or staggered cron polling.
- Edge prior probabilities and Beta-PERT dwell distributions in built-in digital twins are expert-calibrated RAND OC1–OC5 priors rather than proprietary frontier-lab red-team incident telemetry (which is non-public).

---

## 6. Reproducibility Checklist

Every claim, figure, and table in this paper can be independently reproduced in under 15 seconds on Node.js 22+:

```bash
# 1. Install dependencies
pnpm install --frozen-lockfile

# 2. (Optional) Re-sync live upstream feeds (MITRE ATLAS, ATT&CK, CISA KEV, NVD 2.0)
pnpm sync:intel

# 3. Reproduce all paper artifacts -> paper/results.json & paper/generated-tables.md
pnpm run reproduce:paper

# 4. Run 68-vector Adversarial Red-Team Gate Fuzzer independently
pnpm run redteam:gates

# 5. Full engineering & SRE verification gate (typecheck + Biome lint + 75 tests + build + production smoke)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```

- **Exact Artifact Hash & Provenance:** [paper/results.json](./paper/results.json) records `corpusMerkleRoot`, `bootstrapSeed: 20261206`, `bootstrapResamples: 1000`, Monte Carlo `seed: 20261205`, and full per-vector red-team traces.
- **Offline Receipt Verification CLI:** `pnpm verify:receipt <dossier.json>` independently validates any exported Threat Dossier JSON without running the server (exit `0` intact, exit `1` on 1-byte tamper).
