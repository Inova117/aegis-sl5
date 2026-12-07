# AEGIS-SL5 — Judge Demo Script (90–120 Seconds) & Apart Research Submission Copy

> **Target Audience:** Apart Research × Security Level 5 (SL5) Judging Panel  
> **Live App URL (local):** `http://127.0.0.1:3085` (Zero API keys required; seeded intact reference dossier on clean boot)  
> **Printable Monograph URL:** `http://127.0.0.1:3085/monograph` (or offline [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html))  
> **Single Source of Truth:** All figures match [paper/results.json](./paper/results.json) verbatim (`N=10,000, seed=20261205`).

---

## Part 1 — Second-by-Second Live Judge Walkthrough (105s)

### `0:00 – 0:20` · Opening Hook & 1-Click Live Proof (`Run Judge Demo`)
1. Open `http://127.0.0.1:3085` (**Attack Graph Ops** on the 100K-GPU Frontier Training Supercluster under **RAND OC5**, showing `SL1 (28.4)` and `P(Exfil) = 79.08%` with cyber-only controls).
2. Click **`Run Judge Demo`** in the top-right header (or load `/?demo=1`).
3. **Talk track:** *"Everything on screen executed live through our frozen V13 neuro-symbolic pipeline (`src/llm/pipeline.ts`) over **1,330 live Merkle-sealed records** (including **260/260** CISA KEVs enriched with official `CVEProject/cvelistV5` CVSS vectors & affected products): Gates 1–5 blocked 3/3 false claims, SHA-256 Merkle verification pinpointed a 1-digit mutation (`0.78 → 0.79`), and exact Pareto search shifted OC5 scenario exfil risk from `79.08% (SL1)` to `0.64% (SL5)` at `$11.20M/yr` and `4.1%` GPU tax—yielding a **Paired-World Monte Carlo (`N=2,000` shared-prior + illustrative Beta-exfil worlds) median risk reduction of `119.6×` (`5th–95th percentile: 74×–197×`)**. On an **independent third-party paraphrased blind benchmark (`n=150`, frozen in git commit `6196c9d` BEFORE V13 verifier commit `657a772`, evaluated in a single untuned pass)**, AEGIS-SL5 achieves **`96.2%` Precision, `68.0%` Recall, `79.7%` F1, and `2.7%` FPR** (`100%` true paraphrases, `90%` true negative-polarity CVSS, `86.7%` CVSS/polarity/mechanism)."*
4. Click **`Apply Optimal SL5 Controls`** to watch the live attack graph collapse to **SL5 (`0.64%`)**.

### `0:20 – 0:50` · Production V13 6-Gate Auditor, SQLite FTS5 Search & Human Sign-Off
1. Click **`6-Gate Auditor`**, search **`NVIDIAScape`** in the SQLite FTS5 forensic bar (`AEGIS-REF-SL5-01`), then click **`Red-Team Hallucination Stress`**.
2. Sign a claim as **`Analyst Confirmed`** and click **`Finalize Signed Dossier`** (atomic SQLite WAL `BEGIN IMMEDIATE`, exportable as SARIF 2.1.0 / STIX 2.1 / Markdown / JSON).

### `0:50 – 1:10` · Independent 1-Byte Tamper Proof (`Verify Receipt`)
1. Open **`Verify Receipt`** and click **`Simulate 1-Byte Tamper`** (offline CLI equivalent: `pnpm verify:receipt <file.json>`).

### `1:10 – 1:45` · Independent Third-Party Blind Benchmark & Printable Monograph
1. Click **`Benchmark & NLI Ablation`** to show **Table 1 (Independent Third-Party Paraphrased Blind Benchmark `n=150`, commit `6196c9d` → `657a772`, untuned)**, **Table 1B (`n=140` Auto-Generated Template Split)**, **Table 2 (`n=224` 5-Way Ablation & `36`-Probe Regression Suite)**, and **Table 3 (`68`-Vector Red-Team & Curated Public Advisory Split)**.
2. Click **`Read Paper / PDF`** (`GET /monograph`) to show the zero-dependency Swiss Monograph with 4 inline vector SVG figures.

---

## Part 2 — Apart Research Submission Form Copy (Ready to Paste)

### Project Title
`AEGIS-SL5: Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Frontier AI Data Centers`

### Short Summary (≤ 280 chars)
`Receipt-backed neuro-symbolic threat intel & SL5 scenario engine over 1,330 live NVD/cvelistV5/EPSS records. Single untuned pass on independent third-party blind benchmark (n=150): 96.2% prec, 68.0% rec, 79.7% F1, 2.7% FPR; OC5 paired-world MC: 74×–197× risk reduction.`

### Empirical Validation & Honest Limitations (Auditable Git-Frozen Blind Protocol)
- **Headline Independent Third-Party Paraphrased Blind Benchmark (`n=150`, frozen commit `6196c9d`, `verifierInspected=false`, `claimsSha256 = ef7755ed65b8…`, evaluated ONCE untuned on frozen V13 commit `657a772`):** **`96.2%` Precision [87.3–99.0], `68.0%` Recall [56.8–77.5], `79.7%` F1, `2.7%` FPR [0.7–9.2]** (`45/45` true affirmative paraphrases, `10/10` true ATT&CK, `18/20` true negative-polarity CVSS, `13/15` each on CVSS distortions, polarity inversions & mechanism exaggerations; open frontier errors in non-adjacent vendor/product swaps `6/15` and ATT&CK/APT hallucinations `6/15`).
- **Auto-Generated KEV/ATT&CK Template Split (`n=140`):** **`98.1%` Precision, `75.7%` Recall, `85.5%` F1, `1.4%` FPR**.
- **Developer-Authored Structured Adversarial Stress Suite (`n=224`) & Regression Suite (`n=36`):** `L4` V13 Hybrid achieves **`98.6%` Precision, `96.1%` Recall, `97.3%` F1, `2.8%` FPR** (vs. `7.9%` regex recall, `75.7%` pure NLI recall) and **`100.0%` (`36/36`)** on the regression suite.
- **68-Vector Red-Team & Curated Public Advisory Split (`N=18`):** **`94.2%` Recall / `0.0%` FPR** (`3` disclosed external-oracle limits) and **`90.0%` Recall / `0.0%` FPR** (vs. `25.0%` regex FPR).

### Reproducibility Commands
```bash
pnpm install --frozen-lockfile
npx tsx scripts/run-third-party-blind-eval.ts  # Single-pass verification on frozen third-party blind benchmark (n=150)
pnpm run reproduce:paper                       # Single source of truth -> paper/results.json & paper/generated-tables.md
pnpm run build:paper-html                      # Compiles offline submission/AEGIS-SL5-Monograph.html (4 inline SVGs, 0 ext deps)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
