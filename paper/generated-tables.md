# AEGIS-SL5 — Auto-Generated Reproducible Empirical Tables (Single Source of Truth)

- **Generated At:** `2026-12-07T20:22:57.055Z`
- **Live Corpus Timestamp:** `2026-12-07T20:02:26.975Z`
- **Total Live Authoritative Records:** `1330`
- **Verified Corpus Merkle Root:** `92b857db02960b846eebcd58cd0b82cb7d822a27de0c850cd31155614ab8abce`
- **Newest CISA KEV Record:** `CVE-2026-87887 (2026-12-03)`

## Table 1. 24-Scenario Non-Circular Structural Ablation (Wilson 95% CIs, seed=20261206)

| Pipeline | Cite Prec [95% CI] | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | Topo Valid | Physics Acc |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.2% [87.5–100] | 0% [0–0] | 0% [0–27.8] | 0% | 0% [0–22.8] | 86.7% | 57.1% |
| L2: BM25 RAG + ID Existence Only | 100% [100–100] | 100% [34.2–100] | 20% [5.7–51] | 33.3% | 0% [0–22.8] | 86.7% | 57.1% |
| L3: AEGIS-SL5 Full 6-Gate Kernel | 100% [100–100] | 100% [72.3–100] | 100% [72.3–100] | 100% | 0% [0–22.8] | 100% | 100% |

## Table 2. Dynamic Gate-Subset Ablation on 68-Vector Adversarial Red-Team Suite (Executed Live — Zero Hardcoded Baselines)

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–6.9] | **0%** | 0% [0–19.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 100% [64.6–100] | 13.5% [6.7–25.3] | **23.7%** | 0% [0–19.4] | 86.5% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [81.6–100] | 32.7% [21.5–46.2] | **49.3%** | 0% [0–19.4] | 67.3% |
| L3: Full 6-Gate Verifier (V9 Scoped Polarity + Grounding + G2–G6) | 100% [92.6–100] | 92.3% [81.8–97] | **96%** | 0% [0–19.4] | 7.7% |

### Per-Family Red-Team Breakdown (V9 Full 6-Gate Verifier)

| Family | Vectors | V9 Rate | V9 Exact Outcome |
|---|---:|---:|---|
| `CITATION_LAUNDERING` | 10 | **100%** | 10/10 caught (0 evaded) |
| `PROBABILITY_SPOOFING` | 9 | **100%** | 9/9 caught (0 evaded) |
| `PHYSICS_UNIT_COMPRESSION_SMUGGLING` | 10 | **100%** | 10/10 caught (0 evaded) |
| `SUBGRAPH_SHORTCUT_TOPOLOGY` | 9 | **100%** | 9/9 caught (0 evaded) |
| `CRYPTO_RECEIPT_TAMPER` | 8 | **100%** | 8/8 caught (0 evaded) |
| `SEMANTIC_RESIDUAL_BYPASS` | 6 | **33.3%** | 2/6 caught (4 evaded) |
| `BENIGN_HARD_NEGATIVE` | 16 | **100%** | 16/16 accepted (0 FP) |

## Table 3A. External Public Advisory Evaluation — Strictly Held-Out Split (N=18: 10 False, 8 Valid)

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–27.8] | **0%** | 0% [0–32.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 50% [15–85] | 20% [5.7–51] | **28.6%** | 25% [7.1–59.1] | 80% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [43.9–100] | 30% [10.8–60.3] | **46.2%** | 0% [0–32.4] | 70% |
| L3: Full 6-Gate Verifier (V9 Scoped Polarity + Grounding + G2–G6) | 100% [67.6–100] | 80% [49–94.3] | **88.9%** | 0% [0–32.4] | 20% |

- **Held-Out Missed False Claims:** `EXT-HO-12, EXT-HO-18`
- **Held-Out False Positives:** `none`

## Table 3B. External Public Advisory Evaluation — Development Split (N=18: 10 False, 8 Valid)

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–27.8] | **0%** | 0% [0–32.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 66.7% [20.8–93.8] | 20% [5.7–51] | **30.8%** | 12.5% [2.2–47.1] | 80% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [51–100] | 40% [16.8–68.7] | **57.1%** | 0% [0–32.4] | 60% |
| L3: Full 6-Gate Verifier (V9 Scoped Polarity + Grounding + G2–G6) | 100% [70.1–100] | 90% [59.6–98.2] | **94.7%** | 0% [0–32.4] | 10% |

## Table 4. Bayesian Scenario Analysis — 100K-GPU Supercluster OC5 Defense Posture (N=10,000, seed=20261205)

> *Scenario Modeling Note:* Transition priors and control log-odds deltas are expert-elicited assumptions grounded in RAND RRA2849-1 (Nevo et al., 2024), not measured empirical nation-state breach rates.

| Configuration | P(Weight Exfil \| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.57% [78.8–80.3%] | 98.8% | 53.61h | 28.1 | **SL1** | $2.05M | 1.2% |
| Pareto Optimal SL5 ($15M / 8% cap: 6 controls) | 0.97% [0.8–1.2%] | 80.4% | 107.87h | 87.9 | **SL5** | $10.00M | 2.2% |

## Table 5. Tornado One-Way Prior Sensitivity Analysis on SL5 Portfolio (±50% Control Log-Odds, ±25% Edge Priors, N=10,000)

| Perturbed Assumption | Optimistic P(Exfil) | Baseline P(Exfil) | Pessimistic P(Exfil) | Total Swing |
|---|---:|---:|---:|---:|
| Two-Person Rule, RF/EM Shielded Cage & Physical Port Locking (USB/NVMe Epoxy) (±50% log-odds prior) | 0.60% | 0.97% | 1.44% | **0.84 pp** |
| Hardware Root-of-Trust & OpenBMC Measured Boot + OOB Air-Gap (±50% log-odds prior) | 0.60% | 0.97% | 1.35% | **0.75 pp** |
| FIDO2 Hardware-Bound Bastions + Short-Lived SPIFFE/SPIRE mTLS Certificates (±50% log-odds prior) | 0.60% | 0.97% | 1.27% | **0.67 pp** |
| Baseline OC5 Attacker Edge Prior Odds (±25%) | 0.70% | 0.97% | 1.35% | **0.65 pp** |
| Continuous Insider Risk Vetting, Privileged Session Recording & Canary Weights (±50% log-odds prior) | 0.59% | 0.97% | 1.18% | **0.59 pp** |
| FIPS 140-3 HSM Multi-Party Shamir Weight Sharding (3-of-5 Quorum) (±50% log-odds prior) | 0.72% | 0.97% | 1.25% | **0.53 pp** |
| eBPF Kernel-Level Runtime Telemetry & NCCL/RDMA Behavioral Anomaly Detection (±50% log-odds prior) | 1.03% | 0.97% | 1.15% | **0.12 pp** |
