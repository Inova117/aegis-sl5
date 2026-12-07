# Apart Research × Security Level 5 (SL5) — Official Submission Dossier

## Project Title
**AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers**

## One-Line Summary
An open-source, receipt-backed threat intelligence and SL5 scenario-modeling platform whose production V14 pipeline (`src/llm/pipeline.ts`) audits every atomic claim via **Clause-Scoped Grammatical Negation Parity + Complete Bidirectional 6-Axis CVSS 3.x/4.0 + Corpus-Derived Vendor/Product CPE Lexicon + Structured Prose APT/ATT&CK Grounding + Reporting-Frame Stripping + Disjoint-Dev-Calibrated Local ONNX `Xenova/DeBERTa-v3-base-mnli-fever-anli` (G1–G6)** anchored in **1,330 live SHA-256 Merkle-sealed MITRE/CISA/`CVEProject/cvelistV5`/NVD/FIRST.org EPSS records**, with transactional SQLite WAL + FTS5 human sign-off and `N=2,000` Paired-World Monte Carlo sensitivity.

---

## Why This Matters for Apart Research & SL5

1. **Verifiability Over Vibes ("Human analysts can reliably check and trust"):** Every atomic claim carries verbatim upstream MITRE/CISA/`cvelistV5`/NVD descriptions, live CVSS 3.x/4.0 vectors & affected products, live FIRST.org EPSS probabilities, official URLs, G1–G6 gate traces, canonical SHA-256 Merkle leaf receipts, and a cryptographically chained SQLite WAL + FTS5 human sign-off ledger. Any 1-byte tamper is pinpointed offline via `pnpm verify:receipt`.
2. **100% Live Authoritative Corpus (`1,330` upstream records, Merkle Root `1f18ed34e11d870feb60d334b10db45ff83335f1744cdbea8b143549176d6242`):**
   - **170** MITRE ATLAS AI techniques + **884** full MITRE ATT&CK Enterprise STIX 2.1 records (**706** techniques + **178** APTs)
   - **260/260** AI-DC CISA KEV vulnerabilities enriched live via official **`CVEProject/cvelistV5`** (**260/260** CVSS vectors, **254/260** official CNA affected products, **260/260** verbatim English descriptions, **260/260** live FIRST.org EPSS)
   - **16/16** AI-DC CVEs live-verified against **NIST NVD API v2.0** (`16/16` CVSS 3.1 vectors & CPEs + `16/16` live FIRST.org EPSS)
3. **Auditable Git-Frozen Independent Third-Party Blind Evaluation (`paper/results.json`):**
   - **Headline Primary — Independent Third-Party Paraphrased Blind Benchmark (`n=150`, authored by `independent-claude-opus-5-5-blind-author`, `verifierInspected=false`, frozen commit `6196c9d`, `claimsSha256 = ef7755ed65b8ca33…`, evaluated ONCE untuned on frozen V14 commit `81b6114`):**
     - **`95.4%` Precision [87.3–98.4] · `82.7%` Recall [72.6–89.6] (`+14.7 pp` over V13) · `88.6%` F1 (`+8.9 pp`) · `4.0%` FPR [1.4–11.1]** (`45/45` true affirmative paraphrases, `10/10` true ATT&CK, `15/15` cross-vendor product swaps, `14/15` CVSS distortions, `13/15` polarity inversions, `17/20` true negative-polarity CVSS, `12/15` mechanism exaggerations; open frontier in subtle ATT&CK/APT hallucinations `8/15`).
   - **Auto-Generated KEV/ATT&CK Template Split (`n=140`):** **`98.4%` Precision, `88.6%` Recall (`+12.9 pp` over V13), `93.2%` F1, `1.4%` FPR**.
   - **Disjoint Dev Calibration Split (`n=24`, `data/dev-calibration-split.json`):** **`100.0%` Precision, `100.0%` Recall, `0.0%` FPR** (`0` overlap with V10 & `0` CVE overlap with frozen blind set).
   - **Structured Adversarial Stress Suite (`n=224`, developer-authored 5-way ablation):** `L1` Regex (`7.9%` Rec, `16.7%` FPR) → `L3` Pure Local DeBERTa (`75.0%` Rec, `2.8%` FPR) → `L2` Symbolic (`92.1%` Rec, `0.0%` FPR) → **`L4` V14 Hybrid (`98.6%` Prec, `95.4%` Rec, `97.0%` F1, `2.8%` FPR)**.
   - **Adversarial Regression Suite (`n=36`):** **`100.0%` Precision, `100.0%` Recall, `100.0%` F1, `0.0%` FPR**.
   - **68-Vector Red-Team & Curated Public Advisory Split (`N=18`):** **`94.2%` Recall / `0.0%` FPR** (`3` disclosed external-oracle limits) and **`90.0%` Recall / `0.0%` FPR** vs. `25.0%` regex FPR.
4. **Bayesian Scenario Analysis & Paired-World Monte Carlo Sensitivity (`N=2,000` shared-prior worlds):**
   - Framing RAND RRA2849-1 (Nevo et al., 2024) priors and illustrative `Beta(9, 11)`/`κ=24` exfiltration scenario priors transparently as scenario assumptions (not empirical RAND fits), Pareto-optimal SL5 controls shift 100K-GPU OC5 scenario exfil probability from **`79.08% (SL1)`** to **`0.64% (SL5)`** at `$11.20M/yr` and `4.1%` GPU tax (`median 119.6×`, `p5–p95: 74×–197×`; max Tornado swing `0.75 pp`).

---

## Core Artifacts & Reproducibility

| Artifact | Path / Command | Purpose |
|---|---|---|
| Full Research Paper | [PAPER.md](../PAPER.md) | Complete scientific paper reconciled 100% with `paper/results.json` |
| Standalone Printable Monograph | [AEGIS-SL5-Monograph.html](./AEGIS-SL5-Monograph.html) (`GET /monograph`) | Zero-dependency offline Swiss Monograph with 4 inline vector SVG figures |
| Headline Independent Blind Benchmark | [data/third-party-blind-eval.json](../data/third-party-blind-eval.json) (`GET /api/benchmark/third-party-blind`) | 150 independent third-party paraphrased claims frozen in commit `6196c9d` (`claimsSha256 = ef7755ed…`) |
| Auto-Generated Template Split | [data/blind-nvd-stix-eval.json](../data/blind-nvd-stix-eval.json) (`GET /api/benchmark/blind`) | 140 seeded template claims over 50 unseen KEVs + 20 unseen ATT&CK techniques |
| Structured Adversarial Stress Suite | [data/eval-benchmark-v10.json](../data/eval-benchmark-v10.json) (`GET /api/benchmark/v10`) | 224 developer-authored stress claims for 5-way Symbolic vs. NLI ablation |
| Adversarial Regression Suite | [src/benchmark/generalizationSuite.ts](../src/benchmark/generalizationSuite.ts) (`GET /api/benchmark/generalization`) | 36 live regression probes tracking previously discovered failure modes |
| One-Command Reproducibility | `pnpm run reproduce:paper` & `npx tsx scripts/run-third-party-blind-eval.ts` | Single source of truth → `paper/results.json` & `paper/generated-tables.md` |
| Full CI & Production Smoke | `pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke` | Strict TS + Biome (`0` warnings/infos) + **91/91 tests** + Vite/esbuild + live HTTP/SIGTERM smoke |
