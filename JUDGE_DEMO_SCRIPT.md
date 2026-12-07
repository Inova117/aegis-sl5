# AEGIS-SL5 — Judge Demo Script (90–120 Seconds) & Apart Research Submission Copy

> **Target Audience:** Apart Research × Security Level 5 (SL5) Judging Panel  
> **Live App URL (local):** `http://127.0.0.1:3085` (Zero API keys required; seeded intact reference dossier on clean boot)  
> **Printable Monograph URL:** `http://127.0.0.1:3085/monograph` (or offline [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html))

---

## Part 1 — Second-by-Second Live Judge Walkthrough (105s)

### `0:00 – 0:20` · Opening Hook & 1-Click Live Proof (`Run Judge Demo`)
1. Open `http://127.0.0.1:3085` (**Attack Graph Ops** on the 100K-GPU Frontier Training Supercluster under **RAND OC5**, showing `SL1 (27.9)` and `P(Exfil) = 79.80%` with cyber-only controls).
2. Click **`Run Judge Demo`** in the top-right header (or load `/?demo=1`).
3. **Talk track:** *"Everything on screen just executed live in under 250 milliseconds with zero mocks: Gate 1–5 blocked 3/3 OC5 hallucinations, SHA-256 Merkle verification pinpointed a 1-digit probability mutation (`0.78 → 0.79`), exact Pareto search collapsed OC5 weight-theft risk **82×** from `79.57% (SL1)` to `0.97% (SL5)` at `$10.00M/yr` and `2.2%` GPU tax, and our 68-vector V7 red-team fuzzer verified **94.2% detection** at **0.0% false positives**."*
4. Click **`Apply Optimal SL5 Controls`** to close the drawer and watch the live attack graph collapse to **SL5 (`0.97%`)** in real time.

### `0:20 – 0:50` · Proof-Carrying 6-Gate Auditor, SQLite FTS5 Search & Human Sign-Off
1. Click the **`6-Gate Auditor`** tab.
2. Point to the **FTS5 forensic search bar** above `Persisted SQLite ledger`: type **`NVIDIAScape`** (or **`CVE-2025-23266`**) → instant sub-millisecond `FTS5` hit (`AEGIS-REF-SL5-01`), click **`Clear`**.
3. Click **`Red-Team Hallucination Stress`** to watch live 6-Gate verification block:
   - `G1`: fabricated `CVE-2025-99412` & polarity-inverted claims (`RT-SR-02`),
   - `G2`: wrong-layer and live STIX APT sovereign-attribution mismatches (`RT-SR-04`),
   - `G3`: impossible reverse graph hops (`n_model_weights → n_vendor_supply`),
   - `G4`: physically impossible 12h DNS exfiltration of 2T FP8 weights (`~1.8 TiB`),
   - `G5`: non-monotonic chains & fabricated priors diverging `> ±0.25` from the Bayesian edge posterior (`RT-SR-03`).
4. Sign a claim as **`Analyst Confirmed`** and click **`Finalize Signed Dossier`** — stored inside an atomic SQLite WAL `BEGIN IMMEDIATE` transaction with chained `reviewSha256` + `signedBundleHash`, exportable as **SARIF 2.1.0 / STIX 2.1 / Markdown / JSON**.

### `0:50 – 1:10` · Independent 1-Byte Tamper Proof (`Verify Receipt`)
1. Click **`Verify / Tamper ↗`** to open the **`Verify Receipt`** console.
2. Click **`Simulate 1-Byte Tamper`** — independent canonical SHA-256 Merkle verification immediately flags the exact modified leaf ID and mismatched Merkle root (also reproducible offline via `pnpm verify:receipt <file.json>`).

### `1:10 – 1:45` · Scientific Rigor, Honest Limits & Printable Monograph
1. Click **`24-Scn Ablation`** to show:
   - **Figure 1–3 & Table 1:** Non-circular 24-scenario structural ablation (1,000× seeded bootstrap 95% CIs): `L2` BM25 RAG + ID catches only `20%` of hallucinations (`Brier 0.1779`) vs. `L3` AEGIS-SL5 6-Gate catching `100%` (`0%` FP, `Brier 0.0286`).
   - **68-Vector Adversarial Red-Team Gate Audit:** V5 (`48.1%`, `12.5%` FP) → V7 (`94.2% [84.4–98.0%]`, `0.0%` FP, `F1 = 97.0%`) with **explicit honest disclosure of the 3 remaining theoretical semantic limits** (`RT-SR-01`, `RT-SR-05`, `RT-SR-06`) that justify mandatory human sign-off.
2. Click **`Read Paper / PDF`** in the top header (opens `GET /monograph` in a new tab) to show the zero-dependency, print-ready Swiss Monograph with inline vector SVG figures compiled directly from `paper/results.json`.

---

## Part 2 — Apart Research Submission Form Copy (Ready to Paste)

### Project Title
`AEGIS-SL5: Proof-Carrying Neuro-Symbolic Threat Intelligence & Probabilistic Attack-Graph Engine for Frontier AI Data Centers`

### Short Summary (≤ 280 chars)
`Open-source proof-carrying threat intelligence & SL5 attack-graph engine. Audits every LLM/BM25 claim via 6 deterministic gates (G1–G6) over 545 live Merkle-sealed MITRE/CISA/NVD records: 94.2% red-team detection, 0% FP (F1 97%), and 82× OC5 exfil risk reduction.`

### Problem Statement
Frontier AI laboratories defending multi-terabyte model weights against RAND Operational Capacity 5 (OC5) nation-state adversaries cannot rely on unverified LLM threat-modeling copilots. Unconstrained LLMs fabricate CVEs, propose topologically impossible lateral transitions across air-gapped compute fabrics, violate Shannon/bandwidth exfiltration physics, invert claim polarity, misattribute campaigns across rival state actors, and output uncalibrated probabilities that distort multi-million-dollar SL5 defense budgets.

### Solution & Key Technical Contributions
1. **Live SHA-256 Merkle-Sealed Threat Corpus (`pnpm sync:intel`):** Syncs 545 live upstream records—170 MITRE ATLAS techniques, 99 MITRE ATT&CK Enterprise STIX 2.1 records (86 TTPs + 13 APT groups), 260 AI-DC CISA KEV vulnerabilities (newest `CVE-2026-87887`, `2026-12-03`), and 16 NIST NVD 2.0 AI-DC CVEs—pinned to a SHA-256 Merkle root verified on boot (`8e928b1d2e8beeb3755e00f569abea3ff69dcec93f719b5f90e8d63b74ad9022`).
2. **6-Gate Deterministic Verification Kernel (G1–G6):** Audits every atomic claim (deterministic BM25 or BYOK OpenRouter/OpenAI/Anthropic/Gemini) for citation existence, lexical entailment & negation polarity (`G1`), MITRE stratum + live STIX APT/sovereign attribution (`G2`), directed graph reachability (`G3`), Shannon/bandwidth exfiltration physics & lossless compression bounds (`G4`), Kolmogorov monotonicity & Bayesian edge posterior anchoring (`G5`), and canonical SHA-256 Merkle provenance (`G6`).
3. **Human-Verifiable Transactional Ledger (`SQLite WAL + FTS5`):** Atomic `BEGIN IMMEDIATE` persistence, versioned `schema_migrations`, sub-millisecond SQLite FTS5 forensic search (`GET /api/dossiers/search`), cryptographically chained analyst sign-off (`CONFIRMED` / `DISPUTED` / `NEEDS_ESCALATION`), offline receipt verification (`pnpm verify:receipt`), OpenAPI 3.1.0 (`GET /api/openapi.json`), and SARIF 2.1.0 / STIX 2.1 export.
4. **Seeded OC5 Monte Carlo & Exact Pareto SL5 Optimizer:** Evaluates 100K-GPU H100/B200 training digital twins (and custom JSON/YAML topologies), collapsing OC5 weight-exfiltration risk **82×** from `79.57% [78.8–80.3%] (SL1)` to `0.97% [0.8–1.2%] (SL5)` at `$10.00M/yr` and `2.2%` GPU tax.

### Empirical Validation & Honest Limitations
- **24-Scenario Non-Circular Structural Ablation (1,000× Bootstrap 95% CI):** `L2` BM25 RAG + ID catches `20.0% [0–50%]` of hallucinations (`Brier 0.1779`) vs. `L3` AEGIS-SL5 6-Gate catching `100.0% [100–100%]` with `0.0%` FP and `6.2×` lower Brier error (`0.0286 [0.0153–0.0462]`).
- **68-Vector Adversarial Red-Team Fuzzer (V5 → V7):** Hardening raised overall detection from `48.1%` (21/46 deterministic bypasses evaded, `12.5%` FP) to **`94.2% [84.4–98.0%]`** (`49/52` caught, `F1 = 97.0%`, **`0.0%`** FP across 16 benign hard negatives).
- **Honest Remaining Limits (`3/52` = `5.8%`):** `RT-SR-01` (physical silicon-melt fabrication requiring domain NLI), `RT-SR-05` (`runc 1.2.4` patched version-range lie requiring CPE 2.3 evaluation), and `RT-SR-06` (zero-outbound-route policy contradiction requiring live firewall ACL telemetry). These explicitly justify mandatory human sign-off rather than autonomous execution.

### Reproducibility Commands
```bash
pnpm install --frozen-lockfile
pnpm run reproduce:paper      # Emits paper/results.json & paper/generated-tables.md (< 0.25s)
pnpm run build:paper-html     # Compiles offline submission/AEGIS-SL5-Monograph.html (0 external deps)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```
