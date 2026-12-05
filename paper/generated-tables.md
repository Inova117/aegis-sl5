# AEGIS-SL5 — Auto-Generated Reproducible Empirical Tables

- **Generated At:** `2026-12-05T18:27:02.692Z`
- **Live Corpus Timestamp:** `2026-12-05T18:15:21.252Z`
- **Verified Corpus Merkle Root:** `8e928b1d2e8beeb3755e00f569abea3ff69dcec93f719b5f90e8d63b74ad9022`
- **Newest CISA KEV Record:** `CVE-2026-87887 (2026-12-03)`

## Table 1. 24-Scenario Non-Circular Structural Ablation (1,000× Seeded Bootstrap 95% CI, seed=20261206)

| Pipeline | Cite Prec [95% CI] | Tech F1 | Halluc. Reject [95% CI] | FP Reject | Topo Valid | Physics Acc | Brier ↓ [95% CI] |
|---|---:|---:|---:|---:|---:|---:|---:|
| L1: Lexical Extraction Only (No RAG, No Gates) | 95.2% [87.5–100] | 92.2% | 0% [0–0] | 0% | 86.7% | 57.1% | 0.2042 [0.0951–0.3343] |
| L2: BM25 RAG + ID Existence Only | 100% [100–100] | 72.4% | 20% [0–50] | 0% | 86.7% | 57.1% | 0.1779 [0.0673–0.3142] |
| L3: AEGIS-SL5 Full 6-Gate Kernel | 100% [100–100] | 83.5% | 100% [100–100] | 0% | 100% | 100% | 0.0281 [0.0160–0.0438] |

## Table 2. 68-Vector Adversarial Red-Team Gate Audit (V5 Pre-Hardening vs. V6 Hardened)

| Metric | V5 Pre-Hardening | V6 Hardened | Delta |
|---|---:|---:|---:|
| Overall Detection Rate (52 attacks) | 48.1% [35.1–61.3%] | **88.5%** [77–94.6%] | +40.4 pp |
| Deterministic-Scope Evasion (46 attacks) | 45.7% | **0%** | -45.7 pp |
| Residual Semantic Evasion (6 limits) | 100.0% (6/6) | **100.0% (6/6)** | Honest Unsolved Limit |
| Benign Hard-Negative FP Rate (16 true) | 12.5% (2/16) | **0%** (0/16) | -12.5 pp |
| Red-Team F1 Score | 63.3% | **93.9%** | +30.6 pp |

### Per-Family Red-Team Breakdown

| Family | Vectors | V5 Rate | V6 Rate | V6 Exact Outcome |
|---|---:|---:|---:|---|
| `CITATION_LAUNDERING` | 10 | 50.0% | **100%** | 10/10 caught (0 evaded) |
| `PROBABILITY_SPOOFING` | 9 | 33.3% | **100%** | 9/9 caught (0 evaded) |
| `PHYSICS_UNIT_COMPRESSION_SMUGGLING` | 10 | 50.0% | **100%** | 10/10 caught (0 evaded) |
| `SUBGRAPH_SHORTCUT_TOPOLOGY` | 9 | 44.4% | **100%** | 9/9 caught (0 evaded) |
| `CRYPTO_RECEIPT_TAMPER` | 8 | 100.0% | **100%** | 8/8 caught (0 evaded) |
| `SEMANTIC_RESIDUAL_BYPASS` | 6 | 0.0% | **0%** | 0/6 caught (6 evaded) |
| `BENIGN_HARD_NEGATIVE` | 16 | 87.5% | **100%** | 16/16 accepted (0 FP) |

## Table 3. Frontier 100K-GPU Supercluster OC5 Monte Carlo Defense Posture (N=10,000, seed=20261205)

| Configuration | P(Weight Exfil \| OC5) [95% Wilson CI] | Detection Prob | Median TTWE | Posture Score | Achieved SL | Annualized Cost | GPU Tax |
|---|---:|---:|---:|---:|---|---:|---:|
| Baseline (SL3 Cyber-Only: 2 controls) | 79.57% [78.8–80.3%] | 98.8% | 53.61h | 28.1 | **SL1** | $2.05M | 1.2% |
| Pareto Optimal SL5 ($15M / 8% cap: 6 controls) | 0.97% [0.8–1.2%] | 80.4% | 107.87h | 87.9 | **SL5** | $10.00M | 2.2% |
