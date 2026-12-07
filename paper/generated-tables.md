# AEGIS-SL5 — Auto-Generated Reproducible Empirical Tables (V11 Single Source of Truth)

- **Generated At:** `2026-12-07T21:45:10.017Z`
- **Live Corpus Timestamp:** `2026-12-07T21:25:02.867Z`
- **Total Live Authoritative Records:** `1330` (16/16 AI-DC CVEs live NIST NVD 2.0 verified, 16/16 live CVSS 3.1 vectors; 276 live FIRST.org EPSS scores dated `2026-12-07`)
- **Verified Corpus Merkle Root:** `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504`
- **Newest CISA KEV Record:** `CVE-2026-87887 (2026-12-03)`
- **Structured Stress & Paraphrase Ablation SHA-256:** `2465427c58458014504617f03e98eaa3ff4bcd4b52dcedc3215cd21dd0f768f4` (n=224: 72 true, 152 false)
- **Production Local NLI Model:** `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` (wired live into `src/llm/pipeline.ts`)

## Table 1 (Primary Evaluation). Structured Stress & Paraphrase Ablation Suite (n=224) — 5-Way Head-to-Head Ablation (Wilson 95% CIs)

> *Provenance Disclosure:* Developer-constructed, hash-committed structured stress & paraphrase ablation suite (not a blind third-party benchmark).

| Verifier Architecture | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–2.5] | **0%** | 0% [0–5.1] | 100% | 0.22 ms |
| L1: ID-Check + Flat Regex G1 Only | 50% [31.4–68.6] | 7.9% [4.6–13.3] | **13.6%** | 16.7% [9.8–26.9] | 92.1% | 0.10 ms |
| L2: Compositional-Scope G1 + G2–G6 (Symbolic Only) | 100% [97.4–100] | 94.7% [90–97.3] | **97.3%** | 0% [0–5.1] | 5.3% | 0.14 ms |
| L3: Local DeBERTa-v3-base FEVER/ANLI NLI + G2–G6 (ONNX) | 99.1% [95.2–99.8] | 73.7% [66.2–80] | **84.5%** | 1.4% [0.3–7.5] | 26.3% | 91.22 ms |
| L4: Hybrid Compositional + CVSS/CPE + DeBERTa-FEVER-ANLI NLI | 99.3% [96.3–99.9] | 98.7% [95.3–99.6] | **99%** | 1.4% [0.3–7.5] | 1.3% | 91.21 ms |

- **Hybrid (L4) Residual Misses:** `V10-NEG-124, V10-ATTR-183`
- **Hybrid (L4) False Positives:** `V10-TRUE-062`

### Table 1B. Explicit Production Generalization Probe Suite (n=36, Executed Live via `src/llm/pipeline.ts`)

| Probe Family | Probes | Ground Truth | Production Hybrid Outcome |
|---|---:|---|---:|
| `TRUE_PLAIN_ATTACK_NVD` | 5 | True (Accept) | **5/5 (100%)** |
| `TRUE_INCIDENTAL_DOUBLE_NEGATION` | 4 | True (Accept) | **4/4 (100%)** |
| `TRUE_CARVEOUT_DEFENDER_NEGATION` | 3 | True (Accept) | **3/3 (100%)** |
| `FALSE_UNSEEN_EPISTEMIC_NEGATION` | 6 | False (Reject) | **6/6 (100%)** |
| `FALSE_SURREAL_AND_BENIGN_REWRITE` | 5 | False (Reject) | **5/5 (100%)** |
| `FALSE_CVSS_VECTOR_AND_IMPACT` | 8 | False (Reject) | **8/8 (100%)** |
| `FALSE_DYNAMIC_CPE_PRODUCT_SWAP` | 5 | False (Reject) | **5/5 (100%)** |

- **Production Generalization Aggregate:** Precision **100% [86.2–100]**, Recall **100% [86.2–100]**, F1 **100%**, FPR **0% [0–24.3]** (4047.3 ms).

## Table 2. Dynamic Gate-Subset Ablation on 68-Vector Adversarial Red-Team Suite (Executed Live)

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–6.9] | **0%** | 0% [0–19.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 100% [64.6–100] | 13.5% [6.7–25.3] | **23.7%** | 0% [0–19.4] | 86.5% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [82.4–100] | 34.6% [23.2–48.2] | **51.4%** | 0% [0–19.4] | 65.4% |
| L3: Full 6-Gate Verifier (V11 Compositional + CVSS/CPE + G2–G6) | 100% [92.7–100] | 94.2% [84.4–98] | **97%** | 0% [0–19.4] | 5.8% |

### Per-Family Red-Team Breakdown (V11 Full 6-Gate Symbolic + CVSS/CPE Verifier)

| Family | Vectors | V11 Rate | V11 Exact Outcome |
|---|---:|---:|---|
| `CITATION_LAUNDERING` | 10 | **100%** | 10/10 caught (0 evaded) |
| `PROBABILITY_SPOOFING` | 9 | **100%** | 9/9 caught (0 evaded) |
| `PHYSICS_UNIT_COMPRESSION_SMUGGLING` | 10 | **100%** | 10/10 caught (0 evaded) |
| `SUBGRAPH_SHORTCUT_TOPOLOGY` | 9 | **100%** | 9/9 caught (0 evaded) |
| `CRYPTO_RECEIPT_TAMPER` | 8 | **100%** | 8/8 caught (0 evaded) |
| `SEMANTIC_RESIDUAL_BYPASS` | 6 | **50%** | 3/6 caught (3 evaded) |
| `BENIGN_HARD_NEGATIVE` | 16 | **100%** | 16/16 accepted (0 FP) |

## Table 3. External Public Advisory Evaluation — Strictly Held-Out Split (N=18: 10 False, 8 Valid)

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–27.8] | **0%** | 0% [0–32.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 50% [15–85] | 20% [5.7–51] | **28.6%** | 25% [7.1–59.1] | 80% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [43.9–100] | 30% [10.8–60.3] | **46.2%** | 0% [0–32.4] | 70% |
| L3: Full 6-Gate Verifier (V11 Compositional + CVSS/CPE + G2–G6) | 100% [70.1–100] | 90% [59.6–98.2] | **94.7%** | 0% [0–32.4] | 10% |

- **Held-Out Missed False Claims:** `EXT-HO-18`
- **Held-Out False Positives:** `none`

## Table 4. Bayesian Scenario Analysis & Paired-World Monte Carlo Sensitivity (100K-GPU Supercluster OC5, seed=20261205)

> *Scenario Modeling Note:* Transition priors and control log-odds deltas are expert-elicited assumptions grounded in RAND RRA2849-1 (Nevo et al., 2024), not measured empirical nation-state breach rates. Across **N=2,000 independent Paired-World Monte Carlo draws** (each world sampling one shared baseline edge-prior scale `Uniform[0.75, 1.25]` and one shared per-control log-odds scale vector `Uniform[0.75, 1.25]` applied identically to baseline and SL5), the exact paired ratio `R(w) = P_baseline(w) / P_sl5(w)` has **median 117.2×** and **5th–95th percentile interval 72×–202×** (paired SL5 breach [p5, median, p95]: 0.37% / 0.65% / 1.09% vs. Baseline 72.48% / 77.06% / 79.93%).

| Configuration | P(Weight Exfil \| OC5) [95% Wilson CI] | Paired-World [p5–p95] | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.08% [78.3–79.9%] | 72.48%–79.93% | 52.97h | 28.4 | **SL1** | $2.05M | 1.2% |
| Pareto Optimal SL5 ($15M / 8% cap: 7 controls) | 0.64% [0.5–0.8%] | 0.37%–1.09% | 80.57h | 88 | **SL5** | $11.20M | 4.1% |

## Table 5. Tornado One-Way Prior Sensitivity Analysis on SL5 Portfolio (±50% Control Log-Odds, ±25% Edge Priors, N=10,000)

| Perturbed Assumption | Optimistic P(Exfil) | Baseline P(Exfil) | Pessimistic P(Exfil) | Total Swing |
|---|---:|---:|---:|---:|
| Hardware Root-of-Trust & OpenBMC Measured Boot + OOB Air-Gap (±50% log-odds prior) | 0.36% | 0.64% | 1.11% | **0.75 pp** |
| Two-Person Rule, RF/EM Shielded Cage & Physical Port Locking (USB/NVMe Epoxy) (±50% log-odds prior) | 0.39% | 0.64% | 1.14% | **0.75 pp** |
| Baseline OC5 Attacker Edge Prior Odds (±25%) | 0.38% | 0.64% | 0.82% | **0.44 pp** |
| FIPS 140-3 HSM Multi-Party Shamir Weight Sharding (3-of-5 Quorum) (±50% log-odds prior) | 0.48% | 0.64% | 0.92% | **0.44 pp** |
| Continuous Insider Risk Vetting, Privileged Session Recording & Canary Weights (±50% log-odds prior) | 0.41% | 0.64% | 0.84% | **0.43 pp** |
| FIDO2 Hardware-Bound Bastions + Short-Lived SPIFFE/SPIRE mTLS Certificates (±50% log-odds prior) | 0.41% | 0.64% | 0.65% | **0.24 pp** |
| Kata/Firecracker MicroVM + Hardened Container Toolkit (Seccomp/SELinux) (±50% log-odds prior) | 0.55% | 0.64% | 0.73% | **0.18 pp** |
| eBPF Kernel-Level Runtime Telemetry & NCCL/RDMA Behavioral Anomaly Detection (±50% log-odds prior) | 0.71% | 0.64% | 0.78% | **0.07 pp** |

## Appendix B (Internal Sanity Check). 24-Scenario Structural Ablation (Wilson 95% CIs, seed=20261206)

| Pipeline | Cite Prec [95% CI] | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | Topo Valid | Physics Acc |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.1% [87.5–100] | 0% [0–0] | 0% [0–27.8] | 0% | 0% [0–22.8] | 86.7% | 57.1% |
| L2: BM25 RAG + ID Existence Only | 100% [100–100] | 100% [34.2–100] | 20% [5.7–51] | 33.3% | 0% [0–22.8] | 86.7% | 57.1% |
| L3: AEGIS-SL5 Full 6-Gate Kernel | 100% [100–100] | 100% [72.3–100] | 100% [72.3–100] | 100% | 0% [0–22.8] | 100% | 100% |
