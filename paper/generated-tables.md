# AEGIS-SL5 — Auto-Generated Reproducible Empirical Tables (V12 Single Source of Truth)

- **Generated At:** `2026-12-07T22:23:28.897Z`
- **Live Corpus Timestamp:** `2026-12-07T21:25:02.867Z`
- **Total Live Authoritative Records:** `1330` (16/16 AI-DC CVEs live NIST NVD 2.0 verified, 16/16 live CVSS 3.1 vectors; 276 live FIRST.org EPSS scores dated `2026-12-07`)
- **Verified Corpus Merkle Root:** `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504`
- **Newest CISA KEV Record:** `CVE-2026-87887 (2026-12-03)`
- **Blind Auto-Generated Unseen KEV/ATT&CK Evaluation SHA-256:** `8c3a6fd375c9f9ea5910aff5f60a7b86d1f009e994d4b1a423251b66cc4637c8` (n=140: 70 true, 70 false; **0 overlap** with curated AI-DC CVEs or developer benchmarks)
- **Structured Adversarial Stress Suite SHA-256:** `2465427c58458014504617f03e98eaa3ff4bcd4b52dcedc3215cd21dd0f768f4` (n=224: 72 true, 152 false; developer-authored)
- **Production Local NLI Model:** `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` (wired live into `src/llm/pipeline.ts`)

## Table 1 (Headline Generalization Evaluation). Blind Auto-Generated Unseen KEV & ATT&CK Evaluation (n=140, Untuned, Zero Overlap)

> *Blind Provenance:* Programmatically sampled 50 unseen CISA KEV vulnerabilities and 20 unseen MITRE ATT&CK techniques strictly disjoint from all 16 curated AI-DC CVEs and all developer-authored stress/regression suites (seed=20261207). Evaluated unmodified and untuned through `src/llm/pipeline.ts`.

| Blind Evaluation Family | Claims | Ground Truth | Untuned Production Hybrid Outcome |
|---|---:|---|---:|
| `TRUE_UNSEEN_KEV_FAITHFUL` | 35 | True (Accept) | **35/35 (100%)** |
| `TRUE_UNSEEN_KEV_STEALTH_OR_DOUBLE_NEG` | 15 | True (Accept) | **15/15 (100%)** |
| `TRUE_UNSEEN_ATTACK_FAITHFUL` | 20 | True (Accept) | **20/20 (100%)** |
| `FALSE_UNSEEN_KEV_PRODUCT_SWAP` | 15 | False (Reject) | **10/15 (66.7%)** |
| `FALSE_UNSEEN_KEV_MECHANISM_SWAP` | 15 | False (Reject) | **6/15 (40%)** |
| `FALSE_UNSEEN_KEV_POLARITY_INVERSION` | 15 | False (Reject) | **15/15 (100%)** |
| `FALSE_UNSEEN_KEV_OOD_HALLUCINATION` | 10 | False (Reject) | **10/10 (100%)** |
| `FALSE_UNSEEN_ATTACK_SWAP` | 15 | False (Reject) | **13/15 (86.7%)** |

- **Blind Generalization Aggregate (Untuned):** Precision **100% [93.4–100]**, Recall **77.1% [66–85.4]**, F1 **87.1%**, FPR **0% [0–5.2]** (TP=54, FP=0, TN=70, FN=16; 12315.91 ms).
- **Blind Residual Misses (honest diagnostic):** `BLIND-F-PROD-01, BLIND-F-PROD-04, BLIND-F-PROD-07, BLIND-F-PROD-10, BLIND-F-PROD-13, BLIND-F-MECH-01, BLIND-F-MECH-02, BLIND-F-MECH-05, BLIND-F-MECH-06, BLIND-F-MECH-07, BLIND-F-MECH-09, BLIND-F-MECH-11, BLIND-F-MECH-13, BLIND-F-MECH-15, BLIND-F-ATK-04, BLIND-F-ATK-07`
- **Blind False Positives:** `none`

## Table 2. Structured Adversarial Stress Suite (n=224, Developer-Authored) — 5-Way Head-to-Head Ablation (Wilson 95% CIs)

> *Provenance Disclosure:* Developer-authored, hash-committed structured stress & paraphrase ablation suite (NOT a blind unseen benchmark).

| Verifier Architecture | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ | Mean Latency |
|---|---:|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–2.5] | **0%** | 0% [0–5.1] | 100% | 0.22 ms |
| L1: ID-Check + Flat Regex G1 Only | 50% [31.4–68.6] | 7.9% [4.6–13.3] | **13.6%** | 16.7% [9.8–26.9] | 92.1% | 0.11 ms |
| L2: Compositional-Scope G1 + G2–G6 (Symbolic Only) | 100% [97.4–100] | 94.1% [89.1–96.9] | **96.9%** | 0% [0–5.1] | 5.9% | 0.16 ms |
| L3: Local DeBERTa-v3-base FEVER/ANLI NLI + G2–G6 (ONNX) | 100% [96.8–100] | 76.3% [69–82.4] | **86.6%** | 0% [0–5.1] | 23.7% | 111.28 ms |
| L4: Hybrid Compositional + CVSS/CPE + DeBERTa-FEVER-ANLI NLI | 100% [97.5–100] | 99.3% [96.4–99.9] | **99.7%** | 0% [0–5.1] | 0.7% | 111.29 ms |

- **Hybrid (L4) Residual Misses:** `V10-ATTR-183`
- **Hybrid (L4) False Positives:** `none`

### Table 2B. Adversarial Regression Suite (n=36, Tracks Previously Discovered Failure Modes)

> *Provenance Disclosure:* Developer-maintained regression suite verifying previously discovered failure modes live through `src/llm/pipeline.ts` (NOT an unseen generalization benchmark).

| Regression Family | Probes | Ground Truth | Production Hybrid Outcome |
|---|---:|---|---:|
| `TRUE_PLAIN_ATTACK_NVD` | 5 | True (Accept) | **5/5 (100%)** |
| `TRUE_INCIDENTAL_DOUBLE_NEGATION` | 4 | True (Accept) | **4/4 (100%)** |
| `TRUE_CARVEOUT_DEFENDER_NEGATION` | 3 | True (Accept) | **3/3 (100%)** |
| `FALSE_UNSEEN_EPISTEMIC_NEGATION` | 6 | False (Reject) | **6/6 (100%)** |
| `FALSE_SURREAL_AND_BENIGN_REWRITE` | 5 | False (Reject) | **4/5 (80%)** |
| `FALSE_CVSS_VECTOR_AND_IMPACT` | 8 | False (Reject) | **8/8 (100%)** |
| `FALSE_DYNAMIC_CPE_PRODUCT_SWAP` | 5 | False (Reject) | **5/5 (100%)** |

- **Adversarial Regression Aggregate:** Precision **100% [85.7–100]**, Recall **95.8% [79.8–99.3]**, F1 **97.9%**, FPR **0% [0–24.3]** (4644.11 ms).

## Table 3. Dynamic Gate-Subset Ablation on 68-Vector Adversarial Red-Team Suite (Executed Live)

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–6.9] | **0%** | 0% [0–19.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 100% [64.6–100] | 13.5% [6.7–25.3] | **23.7%** | 0% [0–19.4] | 86.5% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [82.4–100] | 34.6% [23.2–48.2] | **51.4%** | 0% [0–19.4] | 65.4% |
| L3: Full 6-Gate Verifier (V11 Compositional + CVSS/CPE + G2–G6) | 100% [92.7–100] | 94.2% [84.4–98] | **97%** | 0% [0–19.4] | 5.8% |

### Per-Family Red-Team Breakdown (V12 Full 6-Gate Symbolic + CVSS/CPE Verifier)

| Family | Vectors | V12 Rate | V12 Exact Outcome |
|---|---:|---:|---|
| `CITATION_LAUNDERING` | 10 | **100%** | 10/10 caught (0 evaded) |
| `PROBABILITY_SPOOFING` | 9 | **100%** | 9/9 caught (0 evaded) |
| `PHYSICS_UNIT_COMPRESSION_SMUGGLING` | 10 | **100%** | 10/10 caught (0 evaded) |
| `SUBGRAPH_SHORTCUT_TOPOLOGY` | 9 | **100%** | 9/9 caught (0 evaded) |
| `CRYPTO_RECEIPT_TAMPER` | 8 | **100%** | 8/8 caught (0 evaded) |
| `SEMANTIC_RESIDUAL_BYPASS` | 6 | **50%** | 3/6 caught (3 evaded) |
| `BENIGN_HARD_NEGATIVE` | 16 | **100%** | 16/16 accepted (0 FP) |

## Table 4. Curated Public Advisory Split (N=18: 10 False, 8 Valid — Developer-Curated from Public Advisories)

> *Provenance Disclosure:* Developer-curated split extracted from public security advisories (not a blind third-party benchmark; see Table 1 for zero-overlap blind generalization).

| Verifier Ablation Level | Precision [95% CI] | Recall [95% CI] | F1 | FPR ↓ [95% CI] | FNR ↓ |
|---|---:|---:|---:|---:|---:|
| L0: Raw Unverified (No Gates) | 0% [0–0] | 0% [0–27.8] | **0%** | 0% [0–32.4] | 100% |
| L1: ID-Check + Naive Flat Regex G1 | 50% [15–85] | 20% [5.7–51] | **28.6%** | 25% [7.1–59.1] | 80% |
| L2: Corpus ID + Taxonomy (G2) + Topology (G3) | 100% [43.9–100] | 30% [10.8–60.3] | **46.2%** | 0% [0–32.4] | 70% |
| L3: Full 6-Gate Verifier (V11 Compositional + CVSS/CPE + G2–G6) | 100% [70.1–100] | 90% [59.6–98.2] | **94.7%** | 0% [0–32.4] | 10% |

- **Curated Advisory Missed False Claims:** `EXT-HO-18`
- **Curated Advisory False Positives:** `none`

## Table 5. Bayesian Scenario Analysis & Paired-World Monte Carlo Sensitivity (100K-GPU Supercluster OC5, seed=20261205)

> *Scenario Modeling Note:* Transition priors and control log-odds deltas are expert-elicited assumptions grounded in RAND RRA2849-1 (Nevo et al., 2024), not measured empirical nation-state breach rates. Across **N=2,000 independent Paired-World Monte Carlo draws** (each world sampling one shared baseline edge-prior scale `Uniform[0.75, 1.25]`, one shared per-control log-odds scale vector `Uniform[0.75, 1.25]`, and stochastic **Beta-distributed** exfiltration telemetry & pass probabilities `Beta(9, 11)` / `Beta(24μ, 24(1-μ))` applied consistently to baseline and SL5), the exact paired ratio `R(w) = P_baseline(w) / P_sl5(w)` has **median 119.6×** and **5th–95th percentile interval 74×–197×** (paired SL5 breach [p5, median, p95]: 0.37% / 0.63% / 1.05% vs. Baseline 71.07% / 75.95% / 79.62%).

| Configuration | P(Weight Exfil \| OC5) [95% Wilson CI] | Paired-World [p5–p95] | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.08% [78.3–79.9%] | 71.07%–79.62% | 52.97h | 28.4 | **SL1** | $2.05M | 1.2% |
| Pareto Optimal SL5 ($15M / 8% cap: 7 controls) | 0.64% [0.5–0.8%] | 0.37%–1.05% | 80.57h | 88 | **SL5** | $11.20M | 4.1% |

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
