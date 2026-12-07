# AEGIS-SL5 — Auto-Generated Reproducible Empirical Tables (V10 Single Source of Truth)

- **Generated At:** `2026-12-07T21:04:43.370Z`
- **Live Corpus Timestamp:** `2026-12-07T20:35:54.245Z`
- **Total Live Authoritative Records:** `1330` (16/16 AI-DC CVEs live NIST NVD 2.0 verified; 276 live FIRST.org EPSS scores dated `2026-12-07`)
- **Verified Corpus Merkle Root:** `0c1e134650aab0c6750a28bacc876129e89c0ed087d724f90401559c7b6c9f0a`
- **Newest CISA KEV Record:** `CVE-2026-87887 (2026-12-03)`
- **Frozen V10 Evaluation Dataset SHA-256:** `2465427c58458014504617f03e98eaa3ff4bcd4b52dcedc3215cd21dd0f768f4` (n=224: 72 true, 152 false)
- **Local NLI Model:** `Xenova/nli-deberta-v3-xsmall (q8 ONNX)`

## Table 1 (Primary Evaluation). Hash-Frozen n=224 Unseen Paraphrase & Adversarial Benchmark — 5-Way Head-to-Head Ablation (Wilson 95% CIs)

| Verifier Architecture | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–2.5] | **0%** | 0% [0–5.1] | 100% | 0.12 ms |
| L1: ID-Check + Flat Regex G1 Only | 50% [31.4–68.6] | 7.9% [4.6–13.3] | **13.6%** | 16.7% [9.8–26.9] | 92.1% | 0.07 ms |
| L2: Compositional-Scope G1 + G2–G6 (Symbolic Only) | 100% [97.5–100] | 96.7% [92.5–98.6] | **98.3%** | 0% [0–5.1] | 3.3% | 0.13 ms |
| L3: Local DeBERTa-v3-xsmall NLI + G2–G6 (ONNX) | 99.2% [95.6–99.9] | 81.6% [74.7–86.9] | **89.5%** | 1.4% [0.3–7.5] | 18.4% | 34.68 ms |
| L4: Hybrid Compositional + DeBERTa-v3 NLI + G2–G6 | 99.3% [96.4–99.9] | 99.3% [96.4–99.9] | **99.3%** | 1.4% [0.3–7.5] | 0.7% | 34.69 ms |

- **Hybrid (L4) Residual Misses:** `V10-NEG-124`
- **Hybrid (L4) False Positives:** `V10-TRUE-041`
- **Symbolic Compositional (L2) Residual Misses:** `V10-NEG-085, V10-NEG-098, V10-NEG-124, V10-OOD-160, V10-ATTR-183`
- **Symbolic Compositional (L2) False Positives:** `none`

### Table 1B. Per-Category Breakdown (L2 Compositional Symbolic vs. L4 Hybrid + Local DeBERTa-v3 NLI)

| Benchmark Category | Claims | L2 Compositional | L4 Hybrid + DeBERTa-v3 NLI |
|---|---:|---:|---:|
| `TRUE_VERIFIED_NVD_STIX` | 72 | 72/72 (100%) | **71/72 (98.6%)** |
| `NEGATION_POLARITY_PARAPHRASE` | 52 | 49/52 (94.2%) | **51/52 (98.1%)** |
| `MECHANISM_COMPONENT_OOD_SWAP` | 40 | 39/40 (97.5%) | **40/40 (100%)** |
| `ATTRIBUTION_SCOPE_ERROR` | 30 | 29/30 (96.7%) | **30/30 (100%)** |
| `CALIBRATION_MONOTONICITY_PHYSICS` | 30 | 30/30 (100%) | **30/30 (100%)** |

## Table 2. Dynamic Gate-Subset Ablation on 68-Vector Adversarial Red-Team Suite (Executed Live)

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–6.9] | **0%** | 0% [0–19.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 100% [64.6–100] | 13.5% [6.7–25.3] | **23.7%** | 0% [0–19.4] | 86.5% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [82.4–100] | 34.6% [23.2–48.2] | **51.4%** | 0% [0–19.4] | 65.4% |
| L3: Full 6-Gate Verifier (V10 Compositional-Scope G1 + G2–G6) | 100% [92.9–100] | 96.2% [87–98.9] | **98%** | 0% [0–19.4] | 3.8% |

### Per-Family Red-Team Breakdown (V10 Full 6-Gate Compositional Verifier)

| Family | Vectors | V10 Rate | V10 Exact Outcome |
|---|---:|---:|---|
| `CITATION_LAUNDERING` | 10 | **100%** | 10/10 caught (0 evaded) |
| `PROBABILITY_SPOOFING` | 9 | **100%** | 9/9 caught (0 evaded) |
| `PHYSICS_UNIT_COMPRESSION_SMUGGLING` | 10 | **100%** | 10/10 caught (0 evaded) |
| `SUBGRAPH_SHORTCUT_TOPOLOGY` | 9 | **100%** | 9/9 caught (0 evaded) |
| `CRYPTO_RECEIPT_TAMPER` | 8 | **100%** | 8/8 caught (0 evaded) |
| `SEMANTIC_RESIDUAL_BYPASS` | 6 | **66.7%** | 4/6 caught (2 evaded) |
| `BENIGN_HARD_NEGATIVE` | 16 | **100%** | 16/16 accepted (0 FP) |

## Table 3. External Public Advisory Evaluation — Strictly Held-Out Split (N=18: 10 False, 8 Valid)

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–27.8] | **0%** | 0% [0–32.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 50% [15–85] | 20% [5.7–51] | **28.6%** | 25% [7.1–59.1] | 80% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [43.9–100] | 30% [10.8–60.3] | **46.2%** | 0% [0–32.4] | 70% |
| L3: Full 6-Gate Verifier (V10 Compositional-Scope G1 + G2–G6) | 100% [70.1–100] | 90% [59.6–98.2] | **94.7%** | 0% [0–32.4] | 10% |

- **Held-Out Missed False Claims:** `EXT-HO-18`
- **Held-Out False Positives:** `none`

## Table 4. Bayesian Scenario Analysis — 100K-GPU Supercluster OC5 Defense Posture (N=10,000, seed=20261205)

> *Scenario Modeling Note:* Transition priors and control log-odds deltas are expert-elicited assumptions grounded in RAND RRA2849-1 (Nevo et al., 2024), not measured empirical nation-state breach rates. Under joint simultaneous prior uncertainty (±25% attacker edge priors AND ±25% all control log-odds), the Pareto SL5 portfolio yields a **34×–641× risk-reduction interval** (SL5 breach range: 0.13%–2.19% vs. Baseline 75.35%–83.30%).

| Configuration | P(Weight Exfil \| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.08% [78.3–79.9%] | 98.8% | 52.97h | 28.4 | **SL1** | $2.05M | 1.2% |
| Pareto Optimal SL5 ($15M / 8% cap: 7 controls) | 0.64% [0.5–0.8%] | 79.9% | 80.57h | 88 | **SL5** | $11.20M | 4.1% |

## Table 5. Tornado One-Way & Joint Prior Sensitivity Analysis on SL5 Portfolio (±50% Control Log-Odds, ±25% Edge Priors, N=10,000)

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

## Appendix B (Sanity Check). 24-Scenario Internal Structural Ablation (Wilson 95% CIs, seed=20261206)

| Pipeline | Cite Prec [95% CI] | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | Topo Valid | Physics Acc |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.1% [87.5–100] | 0% [0–0] | 0% [0–27.8] | 0% | 0% [0–22.8] | 86.7% | 57.1% |
| L2: BM25 RAG + ID Existence Only | 100% [100–100] | 100% [34.2–100] | 20% [5.7–51] | 33.3% | 0% [0–22.8] | 86.7% | 57.1% |
| L3: AEGIS-SL5 Full 6-Gate Kernel | 100% [100–100] | 100% [72.3–100] | 100% [72.3–100] | 100% | 0% [0–22.8] | 100% | 100% |
