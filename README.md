# AEGIS-SL5

**Evidence-Anchored Neuro-Symbolic Threat Intelligence & Scenario Attack-Graph Engine for Security Level 5 (SL5) AI Data Centers**

> **Apart Research × Security Level 5 (SL5) — Threat Intelligence & Threat Modelling Hackathon**  
> Live Corpus Merkle Root (SHA-256): `8fbf167440caca4d0c97d795b45212cfb0ffc8cb08fc1f827376622c4a202504` (**1,330 live upstream records · 16/16 live NVD 2.0 + CVSS 3.1 vectors · 276 live FIRST.org EPSS**)  
> Production Local NLI: `Xenova/DeBERTa-v3-base-mnli-fever-anli (q8 ONNX)` wired live into `src/llm/pipeline.ts`  
> Research Paper: [PAPER.md](./PAPER.md) · Technical Report: [TECHNICAL_REPORT.md](./TECHNICAL_REPORT.md) · Standalone Offline Monograph: [submission/AEGIS-SL5-Monograph.html](./submission/AEGIS-SL5-Monograph.html) (`GET /monograph`) · Judge Walkthrough Script: [JUDGE_DEMO_SCRIPT.md](./JUDGE_DEMO_SCRIPT.md)

---

## Executive Reconciled Empirical Summary (Single Source of Truth: `paper/results.json`)

All figures below are deterministically reproduced by `pnpm run reproduce:paper` ([paper/results.json](./paper/results.json)) using **non-circular standard metrics (Precision, Recall, F1, FPR, FNR, Wilson 95% CIs)** and **live head-to-head ablations (L0 → L1 → L2 → L3 → L4)**—powered in production by **sentence-level `Xenova/DeBERTa-v3-base-mnli-fever-anli` ONNX NLI** plus **live NVD 2.0 CVSS 3.1 / Dynamic CPE verification**, with zero circular scoring, zero hardcoded baselines, and zero spin metrics.

| Evaluation Suite | Dynamic Baseline (L1 Flat Regex / L3 Pure NLI) | **AEGIS-SL5 V11 Production Hybrid Kernel** | Key Scientific Finding |
|---|---:|---:|---|
| **Primary: Structured Stress & Paraphrase Ablation (`n=224`, developer-constructed)** | L1 Regex: `7.9%` Rec, `16.7%` FPR · L3 Pure DeBERTa-FEVER-ANLI: `73.7%` Rec, `1.4%` FPR | **L2 Symbolic + CVSS/CPE: `94.7%` Rec · `0.0%` FPR (`0.15 ms`)**<br>**L4 Production Hybrid: `98.7%` Rec · `1.4%` FPR · `99.0%` F1** | Production Hybrid strictly dominates both symbolic-only & NLI-only tiers |
| **Production Generalization Probe Suite (`n=36`, live via `src/llm/pipeline.ts`)** | — | **100.0% Prec · 100.0% Rec · 100.0% F1 · 0.0% FPR** | Handles plain ATT&CK (`T1078` Slurm), incidental & double negations, unseen epistemic denials, CVSS `AV`/`PR`/`C`/`I`, & dynamic CPE swaps |
| **68-Vector Adversarial Red-Team (Dynamic L0–L3)** | L1 Regex: `13.5%` Rec · L2 Corpus+Tax+Topo: `34.6%` Rec | **100.0% Prec · 94.2% Rec [84.4–98.0] · 97.0% F1 · 0.0% FPR** | `49/52` caught; **3** external-oracle limits (`5.8%` evasion) honestly disclosed |
| **External Real Advisories — Strictly Held-Out (`N=18`)** | L1 Regex: `20.0%` Rec, `28.6%` F1, **`25.0%` FPR** | **100.0% Prec · 90.0% Rec · 94.7% F1 · 0.0% FPR** | Compositional scope eliminates `25%` regex FPR on defender negations |
| **100K-GPU OC5 Bayesian Scenario & Paired-World MC (`N=2,000` worlds)** | Cyber-only SL3: `79.08% [78.3–79.9%] (SL1)` | **0.64% [0.5–0.8%] (`SL5`, `$11.20M`, `4.1% GPU`)** | **Paired-World Median `117.2×` (`p5–p95: 72×–202×`)**; max Tornado swing `0.75 pp` |
| **Live SHA-256 Authoritative Corpus** | Truncated static fixtures | **1,330 live upstream records** (170 ATLAS, 706 ATT&CK, 178 APTs, 260 KEV, 16 NVD CVEs) | **16/16 live NVD 2.0 + CVSS 3.1 vectors** + **276 live FIRST.org EPSS (`2026-12-07`)** |
| **Automated Engineering & SRE Gate** | — | **88/88 tests · 0 lint/typecheck errors · SQLite WAL + FTS5 + OpenAPI 3.1** | Production-ready (`pnpm test:smoke` verified; `0` files `≥ 400` LOC in `src/`) |

> **Honest Provenance & Limitations:** The `n=224` Structured Stress & Paraphrase Suite and `n=36` Generalization Probe Suite are developer-constructed evaluation benchmarks (not blind third-party corpora), complemented by the strictly held-out external public-advisory split (`N=18`). On `n=224`, Production Hybrid (`L4`) leaves `2` residual FNs (`V10-NEG-124`, `V10-ATTR-183`) and `1` FP (`V10-TRUE-062`). On the 68-vector red-team suite, `3` external-oracle limits (`5.8%`) remain open (`RT-SR-01` physical silicon impact, `RT-SR-05` `runc 1.2.4` CPE version range, `RT-SR-06` live firewall ACL telemetry). All OC5 Monte Carlo transition priors and control log-odds deltas are explicitly framed as RAND RRA2849-1 (Nevo et al., 2024) scenario assumptions evaluated via `N = 2,000` Paired-World Monte Carlo (`72×–202×`, median `117.2×`) and `±50%` Tornado sensitivity.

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

    subgraph Kernel["Production Hybrid 6-Gate Verification Kernel (src/llm/pipeline.ts)"]
        G1["G1: Compositional Parity + NVD CVSS/CPE +\nSentence-Level DeBERTa-FEVER-ANLI ONNX"]
        G2["G2: MITRE Stratum & Fail-Closed APT-CVE"]
        G3["G3: Directed Graph Reachability"]
        G4["G4: Transfer & Compressibility Physics"]
        G5["G5: Monotonicity & Bayesian Edge Band"]
        G6["G6: Canonical SHA-256 Merkle Receipt"]
        G1 --> G2 --> G3 --> G4 --> G5 --> G6
    end

    subgraph Engine["SL5 Scenario Twin, Paired-World MC & SQLite Ledger"]
        E1["Paired-World Monte Carlo (N=2,000)\n& Tornado ±50% Sensitivity"]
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

### 1. Attack Graph Operations Room & SL1–SL5 Defense Posture (`N=10,000`, `79.08% → 0.64%`, Paired-World `72×–202×`)
Interactive 5-stratum frontier AI datacenter digital twin with live Yen's K-shortest stealth chains, highest-leverage chokepoints, one-click **`Read Paper / PDF`** (`/monograph`), and **`Run Judge Demo`**.

![AEGIS-SL5 Attack Graph Ops Room](./docs/screenshots/01-ops-attack-graph.png)

### 2. Primary `n=224` NLI Ablation, 36-Probe Production Generalization & Red-Team Audit (`Benchmark & NLI Ablation`)
Leads directly with **Table 1 (n=224 Structured Stress & Paraphrase Ablation: L0–L4 incl. DeBERTa-v3-base FEVER/ANLI NLI + 36-Probe Generalization Suite)** and **Table 2 (68-Vector Red-Team & Held-Out External Advisories)**—zero circular scoring and zero spin metrics.

![AEGIS-SL5 Primary NLI Ablation & Generalization Benchmark](./docs/screenshots/02-ablation-redteam.png)

### 3. Standalone Zero-Dependency Printable Research Monograph (`GET /monograph`)
Compiled directly from `PAPER.md` + `paper/results.json` with 4 inline vector SVG figures (Primary `n=224` 5-Way Symbolic vs. DeBERTa-FEVER-ANLI vs. Hybrid Ablation, Held-Out Dynamic Ablation, Red-Team Family Breakdown, and Paired-World/Tornado Sensitivity), `@media print` A4 pagination, and **0 external network dependencies**.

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
# Reproduce all V11 empirical tables & JSON artifacts (incl. DeBERTa-FEVER-ANLI & Paired-World MC) -> paper/results.json
pnpm run reproduce:paper

# Compile zero-dependency printable monograph -> submission/AEGIS-SL5-Monograph.html (4 inline SVGs)
pnpm run build:paper-html

# Run 68-vector Adversarial Red-Team Gate Fuzzer with dynamic L0-L3 ablation
pnpm run redteam:gates

# Re-sync full live MITRE ATLAS, full ATT&CK STIX 2.1, CISA KEV, 16/16 NVD CVSS/CPE & 276 FIRST.org EPSS feeds
pnpm sync:intel

# Offline cryptographic Merkle + human-review receipt verification CLI (exit 0 intact, exit 1 tampered)
pnpm verify:receipt <exported-dossier.json>

# Full CI & SRE verification gate (typecheck + Biome lint + 88 tests + Vite/esbuild build + HTTP/SIGTERM smoke test)
pnpm typecheck && pnpm lint && pnpm test && pnpm build && pnpm test:smoke
```

### Machine-Readable API Endpoints
- `GET /monograph` (and `/api/monograph`) — Standalone printable Swiss Research Monograph HTML
- `GET /api/openapi.json` — Live OpenAPI 3.1.0 specification
- `GET /api/benchmark/v10?nli=1` — Structured Stress & Paraphrase `n=224` 5-way ablation (Symbolic vs. DeBERTa-FEVER-ANLI vs. Hybrid)
- `GET /api/benchmark/generalization` — Live 36-probe Production Generalization Suite through `src/llm/pipeline.ts`
- `GET /api/dossiers/search?q=NVIDIAScape` — Sub-millisecond SQLite FTS5 forensic ledger search
- `GET /api/external-eval` — Live 36-claim External Public Advisory Dev & Held-Out evaluation
- `POST /api/sensitivity` — Live Paired-World Monte Carlo (`N=2,000`) & Tornado ±50% sensitivity sweep
- `GET /api/health` & `GET /api/ready` — Liveness, corpus Merkle root, and SQLite WAL + FTS5 readiness checks

---

## One-Click Deployment

Hardened multi-stage non-root [Dockerfile](./Dockerfile) (`node:22-alpine`, `PORT=3085`, persistent SQLite volume `/app/data`, healthcheck `/api/health`) plus ready-to-deploy manifests:
- **Fly.io:** [fly.toml](./fly.toml) · **Render:** [render.yaml](./render.yaml) · **Docker:** `docker build -t aegis-sl5 . && docker run -p 3085:3085 -v aegis_data:/app/data aegis-sl5`
