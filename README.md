# AEGIS-SL5

**Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Security Level 5 (SL5) AI Data Centers**

> **Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon**  
> Live Corpus Merkle Root (SHA-256): `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504` (**1,330 live upstream records · 16/16 live NVD 2.0 + CVSS 3.1 vectors · 276 live FIRST.org EPSS**)  
> Production Local NLI: `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` wired live into `src/llm/pipeline.ts`  
> Research Paper: [PAPER.md](./PAPER.md) · Technical Report: [TECHNICAL_REPORT.md](./TECHNICAL_REPORT.md) · Standalone Offline Monograph: [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`) · Judge Walkthrough Script: [JUDGE_DEMO_SCRIPT.md](./JUDGE_DEMO_SCRIPT.md)

---

## Executive Reconciled Empirical Summary (Single Source of Truth: `paper/results.json`)

All figures below are deterministically reproduced by `pnpm run reproduce:paper` ([paper/results.json](./paper/results.json)) using **non-circular standard metrics (Precision, Recall, F1, FPR, FNR, Wilson 95% CIs)** and **live head-to-head ablations (L0 → L1 → L2 → L3 → L4)**—powered in production by **per-clause NVD 2.0 CVSS 3.1 (all 6 dimensions) / Dynamic CPE verification**, **CVSS-corroborated compositional polarity**, and **fail-closed local `Xenova/DeBERTa-v3-base-mnli-fever-anli` ONNX NLI**, with zero circular scoring, zero hardcoded baselines, and zero spin metrics.

| Evaluation Suite | Dynamic Baseline (L1 Flat Regex / L3 Pure NLI) | **AEGIS-SL5 V12 Production Hybrid Kernel** | Key Scientific Finding |
|---|---:|---:|---|
| **Headline Generalization: Blind Auto-Generated Unseen KEV & ATT&CK (`n=140`, 0 overlap, untuned)** | — (evaluated unmodified & untuned via `src/llm/pipeline.ts`) | **100.0% Prec [93.4–100] · 77.1% Rec [66.0–85.4] · 87.1% F1 · 0.0% FPR [0–5.2]** | `70/70` unseen true accepted (`0%` FPR); `100%` polarity/OOD, `86.7%` unseen ATT&CK swaps; un-enriched KEV misses quantify live NVD CVSS/CPE lift |
| **Structured Adversarial Stress Suite (`n=224`, developer-authored 5-way ablation)** | L1 Regex: `7.9%` Rec, `16.7%` FPR · L3 Pure DeBERTa-FEVER-ANLI: `76.3%` Rec, `0.0%` FPR | **L2 Symbolic + CVSS/CPE: `94.1%` Rec · `0.0%` FPR (`0.16 ms`)**<br>**L4 Production Hybrid: `99.3%` Rec · `0.0%` FPR · `99.7%` F1** | Neuro-Symbolic Hybrid (`151/152`, `0/72` FP) strictly dominates both symbolic-only & neural-only tiers |
| **Adversarial Regression Suite (`n=36`, tracks prior failure modes)** | — | **100.0% Prec · 95.8% Rec · 97.9% F1 · 0.0% FPR** | Tracks previously discovered failure modes (NOT an unseen benchmark) |
| **68-Vector Adversarial Red-Team (Dynamic L0–L3)** | L1 Regex: `13.5%` Rec · L2 Corpus+Tax+Topo: `34.6%` Rec | **100.0% Prec · 94.2% Rec [84.4–98.0] · 97.0% F1 · 0.0% FPR** | `49/52` caught; **3** external-oracle limits (`5.8%` evasion) honestly disclosed |
| **Curated Public Advisory Split (`N=18`, developer-curated from public advisories)** | L1 Regex: `20.0%` Rec, `28.6%` F1, **`25.0%` FPR** | **100.0% Prec · 90.0% Rec · 94.7% F1 · 0.0% FPR** | Eliminates `25%` regex FPR on valid defender-visibility negations |
| **100K-GPU OC5 Bayesian Scenario & Paired-World MC (`N=2,000` worlds + Beta Exfil)** | Cyber-only SL3: `79.08% [78.3–79.9%] (SL1)` | **0.64% [0.5–0.8%] (`SL5`, `$11.20M`, `4.1% GPU`)** | **Paired-World Median `119.6×` (`p5–p95: 74×–197×`)** with Beta-sampled exfil pass probs; max Tornado swing `0.75 pp` |
| **Live SHA-256 Authoritative Corpus** | Truncated static fixtures | **1,330 live upstream records** (170 ATLAS, 706 ATT&CK, 178 APTs, 260 KEV, 16 NVD CVEs) | **16/16 live NVD 2.0 + CVSS 3.1 vectors** + **276 live FIRST.org EPSS (`2026-12-07`)** |

> **Honest Provenance & Limitations:** We explicitly separate our **Blind Auto-Generated Unseen KEV/ATT&CK Evaluation (`n=140`, 50 unseen KEVs + 20 unseen ATT&CK techniques, zero overlap, untuned)** from our developer-authored **Structured Adversarial Stress Suite (`n=224`)**, **Adversarial Regression Suite (`n=36`)**, and **Curated Public Advisory Split (`N=18`)**. On the blind split, `14/16` residual misses occur on un-enriched CISA KEV records lacking live NIST NVD 2.0 CVSS 3.1 vectors and CPE arrays. On `n=224`, Production Hybrid (`L4`) leaves `1` residual FN (`V10-ATTR-183`, `0` FPs). On the 68-vector red-team suite, `3` external-oracle limits (`5.8%`) remain open (`RT-SR-01`, `RT-SR-05`, `RT-SR-06`). All OC5 Monte Carlo transition priors and control log-odds deltas are explicitly framed as RAND RRA2849-1 (Nevo et al., 2024) scenario assumptions evaluated via `N = 2,000` Paired-World Monte Carlo with Beta-sampled exfiltration detection (`74×–197×`, median `119.6×`) and `±50%` Tornado sensitivity.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Feeds["Live Authoritative Corpus (1,330 Records · SHA-256 Merkle Tree)"]
        F1["MITRE ATLAS\n(170 Techniques)"]
        F2["Full MITRE ATT&CK STIX 2.1\n(706 TTPs + 178 APTs)"]
        F3["CISA KEV\n(260 AI-DC Vulns · Live EPSS)"]
        F4["NIST NVD 2.0 + FIRST.org EPSS\n(16/16 CVSS 3.1 Vectors & CPEs)"]
    end

    subgraph Synthesis["Threat Claim Synthesis"]
        S1["Okapi BM25 Grounded\n(Zero-Key Local)"]
        S2["On-Demand BYOK Frontier LLMs\n(Claude Opus/Sonnet 5.5 · GPT-6.2 · Gemini 4)"]
    end

    subgraph Kernel["Production Neuro-Symbolic 6-Gate Verification Kernel (src/llm/pipeline.ts)"]
        G1["G1: Per-Clause CVSS 3.1/CPE + Polarity Scope +\nFail-Closed DeBERTa-FEVER-ANLI ONNX"]
        G2["G2: MITRE Stratum & Fail-Closed APT-CVE"]
        G3["G3: Directed Graph Reachability"]
        G4["G4: Transfer & Compressibility Physics"]
        G5["G5: Monotonicity & Bayesian Edge Band"]
        G6["G6: Canonical SHA-256 Merkle Receipt"]
        G1 --> G2 --> G3 --> G4 --> G5 --> G6
    end

    subgraph Engine["SL5 Scenario Twin, Paired-World Beta MC & SQLite Ledger"]
        E1["Paired-World Monte Carlo (N=2,000)\n+ Beta Exfil & Tornado ±50%"]
        E2["Exact Branch-and-Bound\nPareto SL5 Optimizer"]
        E3["SQLite WAL + FTS5 Ledger\n(BEGIN IMMEDIATE + Human Sign-Off)"]
        E4["Contracts & Exports\n(SARIF, STIX 2.1, /monograph, OpenAPI 3.1)"]
    end

    Feeds --> Synthesis --> G1
    G6 --> E3
    Feeds --> E1
    E1 --> E2
    E3 --> E4
```

---

## Visual Tour (1440×900 Production Captures)

### 1. Attack Graph Operations Room & SL1–SL5 Defense Posture (`N=10,000`, `79.08% → 0.64%`, Paired-World `74×–197×`)
Interactive 5-stratum frontier AI datacenter digital twin with live Yen's K-shortest stealth chains, highest-leverage chokepoints, one-click **`Read Paper / PDF`** (`/monograph`), and **`Run Judge Demo`**.

![AEGIS-SL5 Attack Graph Ops Room](./docs/screenshots/01-ops-attack-graph.png)

### 2. Headline Blind Unseen Eval (`n=140`), Structured Stress Suite (`n=224`) & Red-Team Audit (`Benchmark & NLI Ablation`)
Leads directly with **Table 1 (Headline Blind Auto-Generated Unseen KEV & ATT&CK Evaluation, `n=140`, zero overlap, untuned)**, followed by **Table 2 (Structured Adversarial Stress Suite `n=224` L0–L4 & Adversarial Regression Suite `n=36`)** and **Table 3 (68-Vector Red-Team & Curated Public Advisory Split)**—zero circular scoring and zero spin metrics.

![AEGIS-SL5 Blind Generalization & NLI Ablation Benchmark](./docs/screenshots/02-ablation-redteam.png)

### 3. Standalone Zero-Dependency Printable Research Monograph (`GET /monograph`)
Compiled directly from `PAPER.md` + `paper/results.json` with 4 inline vector SVG figures (Blind Unseen Eval `n=140`, Structured Stress `n=224` 5-Way Ablation, Red-Team Family Breakdown, and Tornado + Paired-World Beta MC Sensitivity), `@media print` A4 pagination, and **0 external network dependencies**.

![AEGIS-SL5 Standalone Swiss Research Monograph](./docs/screenshots/03-monograph-paper.png)

---

## Quickstart (Zero API Keys Required)

**Requirements:** Node.js `>= 22.5` (native `node:sqlite` WAL + FTS5) and `pnpm`.

```bash
# Install, build, and launch the full-stack production Operations Room
pnpm install --frozen-lockfile && pnpm build && pnpm start
# Open http://127.0.0.1:3085 (or http://127.0.0.1:3085/monograph for the printable paper)
```

### Reproducibility & Verification Commands

```bash
# Reproduce all V12 empirical tables & JSON artifacts (incl. Blind n=140 + DeBERTa-FEVER-ANLI + Paired-World Beta MC) -> paper/results.json
pnpm run reproduce:paper

# Compile zero-dependency printable monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs)
pnpm run build:paper-html

# Run 68-vector Adversarial Red-Team Gate Fuzzer with dynamic L0-L3 ablation
pnpm run redteam:gates

# Re-sync full live MITRE ATLAS, full ATT&CK STIX 2.1, CISA KEV, 16/16 NVD CVSS/CPE & 276 FIRST.org EPSS feeds
pnpm sync:intel

# Offline cryptographic Merkle + human-review receipt verification CLI (exit 0 intact, exit 1 tampered)
pnpm verify:receipt <exported-dossier.json>

# Full CI & SRE verification gate (typecheck + Biome lint + tests + Vite/esbuild build + HTTP/SIGTERM smoke test)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```

### Machine-Readable API Endpoints
- `GET /monograph` (and `/api/monograph`) — Standalone printable Swiss Research Monograph HTML
- `GET /api/openapi.json` — Live OpenAPI 3.1.0 specification
- `GET /api/benchmark/blind` — Headline Blind Auto-Generated Unseen KEV/ATT&CK Evaluation (`n=140`, zero overlap, untuned)
- `GET /api/benchmark/v10?nli=1` — Structured Adversarial Stress Suite (`n=224`, developer-authored, 5-way ablation)
- `GET /api/benchmark/generalization` — Live 36-probe Adversarial Regression Suite through `src/llm/pipeline.ts`
- `GET /api/dossiers/search?q=NVIDIAScape` — Sub-millisecond SQLite FTS5 forensic ledger search
- `GET /api/external-eval` — Live 36-claim Curated Public Advisory Evaluation (18 dev + 18 curated split)
- `POST /api/sensitivity` — Live Paired-World Monte Carlo (`N=2,000` + Beta exfil) & Tornado ±50% sensitivity sweep
- `GET /api/health` & `GET /api/ready` — Liveness, corpus Merkle root, and SQLite WAL + FTS5 readiness checks

---

## One-Click Deployment

Hardened multi-stage non-root [Dockerfile](./Dockerfile) (`node:22-alpine`, `PORT=3085`, persistent SQLite volume `/app/data`, healthcheck `/api/health`) plus ready-to-deploy manifests:
- **Fly.io:** [fly.toml](./fly.toml) · **Render:** [render.yaml](./render.yaml) · **Docker:** `docker build -t aegis-sl5 . && docker run -p 3085:3085 -v aegis_data:/app/data aegis-sl5`
