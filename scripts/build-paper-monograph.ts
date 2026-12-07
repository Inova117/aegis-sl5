import fs from 'node:fs';
import path from 'node:path';
import type { BlindEvalReport } from '../src/benchmark/blindEval.js';
import type { ThirdPartyBlindEvalReport } from '../src/benchmark/thirdPartyBlindEval.js';
import type { V10BenchmarkReport } from '../src/benchmark/v10Benchmark.js';
import type { TornadoSensitivityReport } from '../src/engine/sensitivity.js';
import type {
  BenchmarkReport,
  ExternalAdvisoryEvalReport,
  RedTeamFuzzerReport,
} from '../src/shared/types.js';

interface PaperResultsArtifact {
  schemaVersion: string;
  reproducedAt: string;
  corpus: {
    generatedAt: string;
    corpusMerkleRoot: string;
    newestCisaKev: string;
    totalRecords: number;
    counts: Record<string, number>;
  };
  thirdPartyBlindEval: ThirdPartyBlindEvalReport;
  blindEval: BlindEvalReport;
  v10Benchmark: V10BenchmarkReport;
  ablation: BenchmarkReport;
  redteam: RedTeamFuzzerReport;
  externalAdvisoryEval: ExternalAdvisoryEvalReport;
  monteCarloSl5CaseStudy: {
    riskReductionInterval: [number, number];
    tornadoSensitivity: TornadoSensitivityReport;
  };
}

function escapeHtml(s: string): string {
  return s
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function renderInlineMarkdown(text: string): string {
  return escapeHtml(text)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*]+)\*/g, '<em>$1</em>')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>');
}

function markdownToHtml(md: string): string {
  const lines = md.split('\n');
  const out: string[] = [];
  let inCode = false;
  let codeLines: string[] = [];
  let inUl = false;
  let inOl = false;
  let tableBuffer: string[] = [];

  const flushLists = () => {
    if (inUl) {
      out.push('</ul>');
      inUl = false;
    }
    if (inOl) {
      out.push('</ol>');
      inOl = false;
    }
  };

  const flushTable = () => {
    if (tableBuffer.length < 2) {
      for (const l of tableBuffer) out.push(`<p>${renderInlineMarkdown(l)}</p>`);
      tableBuffer = [];
      return;
    }
    const parseCells = (row: string) =>
      row
        .trim()
        .replace(/^\|/, '')
        .replace(/\|$/, '')
        .split('|')
        .map((c) => c.trim());

    const headers = parseCells(tableBuffer[0]);
    const bodyRows = tableBuffer.slice(2).map(parseCells);

    out.push('<div class="table-wrap"><table><thead><tr>');
    for (const h of headers) out.push(`<th>${renderInlineMarkdown(h)}</th>`);
    out.push('</tr></thead><tbody>');
    for (const row of bodyRows) {
      out.push('<tr>');
      for (const cell of row) out.push(`<td>${renderInlineMarkdown(cell)}</td>`);
      out.push('</tr>');
    }
    out.push('</tbody></table></div>');
    tableBuffer = [];
  };

  for (const rawLine of lines) {
    const line = rawLine.trimEnd();

    if (line.startsWith('```')) {
      flushLists();
      flushTable();
      if (!inCode) {
        inCode = true;
        codeLines = [];
      } else {
        out.push(`<pre><code>${escapeHtml(codeLines.join('\n'))}</code></pre>`);
        inCode = false;
      }
      continue;
    }
    if (inCode) {
      codeLines.push(rawLine);
      continue;
    }

    if (line.trim().startsWith('|') && line.trim().endsWith('|')) {
      flushLists();
      tableBuffer.push(line);
      continue;
    }
    if (tableBuffer.length > 0) flushTable();

    if (line.trim() === '' || line.trim() === '---') {
      flushLists();
      if (line.trim() === '---') out.push('<hr />');
      continue;
    }

    const hMatch = line.match(/^(#{1,4})\s+(.+)$/);
    if (hMatch) {
      flushLists();
      const level = hMatch[1].length;
      out.push(`<h${level}>${renderInlineMarkdown(hMatch[2])}</h${level}>`);
      continue;
    }

    const olMatch = line.match(/^\d+\.\s+(.+)$/);
    if (olMatch) {
      if (inUl) {
        out.push('</ul>');
        inUl = false;
      }
      if (!inOl) {
        out.push('<ol>');
        inOl = true;
      }
      out.push(`<li>${renderInlineMarkdown(olMatch[1])}</li>`);
      continue;
    }

    const ulMatch = line.match(/^[-*]\s+(.+)$/);
    if (ulMatch) {
      if (inOl) {
        out.push('</ol>');
        inOl = false;
      }
      if (!inUl) {
        out.push('<ul>');
        inUl = true;
      }
      out.push(`<li>${renderInlineMarkdown(ulMatch[1])}</li>`);
      continue;
    }

    flushLists();
    out.push(`<p>${renderInlineMarkdown(line)}</p>`);
  }

  flushLists();
  flushTable();
  return out.join('\n');
}

function buildFig1ThirdPartyBlindSvg(tp: ThirdPartyBlindEvalReport): string {
  const shortLabels: Record<string, string> = {
    TRUE_AFFIRMATIVE_PARAPHRASE: 'True: Affirmative Paraphrases (45)',
    TRUE_ATTACK_TECHNIQUE: 'True: Unseen ATT&CK Paraphrases (10)',
    TRUE_NEGATIVE_POLARITY_CVSS: 'True: Negative-Polarity CVSS (20)',
    FALSE_CVSS_VECTOR_DISTORTION: 'False: CVSS Vector Distortion (15)',
    FALSE_POLARITY_INVERSION: 'False: Polarity Inversion (15)',
    FALSE_IMPACT_MECHANISM_EXAGGERATION: 'False: Impact/Mech Exaggeration (15)',
    FALSE_VENDOR_PRODUCT_SWAP: 'False: Vendor/Product Swap (15)',
    FALSE_ATTACK_APT_HALLUCINATION: 'False: ATT&CK/APT Hallucination (15)',
  };

  const rows = tp.byCategory
    .map((f, idx) => {
      const y = 34 + idx * 25;
      const w = (f.ratePct / 100) * 305;
      const barCol = !f.isFalseCategory
        ? '#166534'
        : f.ratePct >= 80
          ? '#1E3A5F'
          : f.ratePct >= 60
            ? '#B45309'
            : '#B91C1C';
      return `<text x="216" y="${y + 4}" text-anchor="end" font-size="8.4" font-family="ui-monospace, Menlo, monospace" fill="#111110">${escapeHtml(shortLabels[f.category] ?? f.category)}</text>
        <rect x="224" y="${y - 5}" width="${Math.max(2, w)}" height="10" rx="1" fill="${barCol}"/>
        <text x="${231 + w}" y="${y + 4}" font-size="8.6" font-family="ui-monospace, Menlo, monospace" fill="${barCol}" font-weight="600">${f.passed}/${f.total} (${f.ratePct}%)</text>`;
    })
    .join('');

  return `<svg viewBox="0 0 680 248" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Figure 1 Independent Third-Party Paraphrased Blind Benchmark">
    <text x="224" y="14" font-family="ui-monospace, Menlo, monospace" font-size="8.4" fill="#166534" font-weight="600">3rd-Party Blind (n=${tp.totalClaims}, Untuned): Prec ${tp.precisionPct}% · Rec ${tp.recallPct}% · F1 ${tp.f1Score}% · FPR ${tp.falsePositiveRatePct}%</text>
    <line x1="224" y1="22" x2="224" y2="230" stroke="#111110" stroke-width="1"/>
    ${rows}
    <text x="340" y="242" text-anchor="middle" font-size="8" font-family="ui-monospace, Menlo, monospace" fill="#78716C">Frozen ${tp.frozenCommit} → V14 ${tp.verifierCommit} · verifierInspected=false · SHA-256 ${tp.claimsSha256.slice(0, 12)}…</text>
  </svg>`;
}

function buildFig2V10AblationSvg(v10: V10BenchmarkReport): string {
  const shortLabels: Record<string, string> = {
    L0_RAW: 'L0: Raw Unverified',
    L1_REGEX_ONLY: 'L1: Flat Regex G1 Only',
    L2_COMPOSITIONAL_6GATE: 'L2: Compositional G1–G6',
    L3_LOCAL_DEBERTA_NLI_6GATE: 'L3: Local DeBERTa-v3 NLI',
    L4_HYBRID_NLI_6GATE: 'L4: Hybrid Comp. + NLI',
  };
  const colors: Record<string, string> = {
    L0_RAW: '#A8A29E',
    L1_REGEX_ONLY: '#B45309',
    L2_COMPOSITIONAL_6GATE: '#1E3A5F',
    L3_LOCAL_DEBERTA_NLI_6GATE: '#0F766E',
    L4_HYBRID_NLI_6GATE: '#166534',
  };

  const ticks = [0, 25, 50, 75, 100]
    .map((t) => {
      const x = 195 + (t / 100) * 325;
      return `<line x1="${x}" y1="22" x2="${x}" y2="196" stroke="#E3E0D8" stroke-dasharray="2 3"/><text x="${x}" y="212" text-anchor="middle" font-size="9" font-family="ui-monospace, Menlo, monospace" fill="#78716C">${t}%</text>`;
    })
    .join('');

  const rows = v10.ablationModes
    .map((m, idx) => {
      const y = 40 + idx * 33;
      const wRec = (m.recallPct / 100) * 325;
      const wFpr = (m.falsePositiveRatePct / 100) * 325;
      const col = colors[m.modeId] ?? '#1E3A5F';
      const bold = m.modeId === 'L4_HYBRID_NLI_6GATE' ? '600' : '400';
      return `<text x="186" y="${y + 4}" text-anchor="end" font-size="9.2" font-family="ui-monospace, Menlo, monospace" fill="${col}" font-weight="${bold}">${shortLabels[m.modeId] ?? m.modeId}</text>
        <rect x="195" y="${y - 8}" width="${Math.max(2, wRec)}" height="9" rx="1" fill="${col}"/>
        <rect x="195" y="${y + 3}" width="${Math.max(1.5, wFpr)}" height="6" rx="1" fill="#B91C1C"/>
        <text x="${202 + Math.max(wRec, wFpr)}" y="${y + 3}" font-size="8.4" font-family="ui-monospace, Menlo, monospace" fill="#111110">Rec ${m.recallPct}% · F1 ${m.f1Score}% · FPR ${m.falsePositiveRatePct}%</text>`;
    })
    .join('');

  return `<svg viewBox="0 0 680 232" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Figure 1 Structured Stress and Paraphrase 224-Claim 5-Way Ablation">
    <g transform="translate(195, 13)" font-family="ui-monospace, Menlo, monospace" font-size="8.5">
      <rect x="0" y="-6" width="9" height="7" rx="1" fill="#166534"/><text x="13" y="0" fill="#166534">Hallucination Recall (n=152 false)</text>
      <rect x="215" y="-6" width="9" height="7" rx="1" fill="#B91C1C"/><text x="228" y="0" fill="#B91C1C">False Positive Rate (n=72 true)</text>
    </g>
    ${ticks}${rows}
    <text x="340" y="226" text-anchor="middle" font-size="8.2" font-family="ui-monospace, Menlo, monospace" fill="#78716C">Structured Adversarial Stress Suite (n=${v10.totalClaims}, SHA-256 ${v10.datasetSha256.slice(0, 12)}…) · ${v10.localNliModelId}</text>
  </svg>`;
}

function buildFig3RedTeamSvg(artifact: PaperResultsArtifact): string {
  const rt = artifact.redteam;
  const labels: Record<string, string> = {
    CITATION_LAUNDERING: 'Citation Laundering (10)',
    PROBABILITY_SPOOFING: 'Probability Spoofing (9)',
    PHYSICS_UNIT_COMPRESSION_SMUGGLING: 'Physics / Unit Smuggling (10)',
    SUBGRAPH_SHORTCUT_TOPOLOGY: 'Topology Shortcuts (9)',
    CRYPTO_RECEIPT_TAMPER: 'Merkle Receipt Tamper (8)',
    SEMANTIC_RESIDUAL_BYPASS: 'External-Oracle Limits (6)',
    BENIGN_HARD_NEGATIVE: 'Benign Hard Negatives (16)',
  };

  const rows = rt.byFamily
    .map((f, idx) => {
      const y = 34 + idx * 28;
      const w = (f.ratePct / 100) * 320;
      const barCol = f.family === 'SEMANTIC_RESIDUAL_BYPASS' ? '#B91C1C' : '#166534';
      const detail = f.isAdversarial ? `${f.caught}/${f.total} caught` : `${f.total - f.falsePositives}/${f.total} accepted`;
      return `<text x="192" y="${y + 4}" text-anchor="end" font-size="9.5" font-family="ui-monospace, Menlo, monospace" fill="#111110">${labels[f.family] ?? f.family}</text>
        <rect x="202" y="${y - 5}" width="${Math.max(2, w)}" height="11" rx="1" fill="${barCol}"/>
        <text x="${209 + w}" y="${y + 4}" font-size="9" font-family="ui-monospace, Menlo, monospace" fill="${barCol}" font-weight="600">${f.ratePct.toFixed(0)}% (${detail})</text>`;
    })
    .join('');

  return `<svg viewBox="0 0 640 240" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Figure 3 68-Vector Red-Team Family Breakdown">
    <text x="202" y="14" font-family="ui-monospace, Menlo, monospace" font-size="9" fill="#166534" font-weight="600">V12 Full 6-Gate: Recall ${rt.detectionRatePct}% [95% CI ${rt.detectionRateCi95[0]}–${rt.detectionRateCi95[1]}%] · F1 ${rt.f1Score}% · FPR ${rt.falsePositiveRatePct}%</text>
    <line x1="202" y1="24" x2="202" y2="225" stroke="#111110" stroke-width="1"/>
    ${rows}
  </svg>`;
}

function buildFig4TornadoSvg(tornado: TornadoSensitivityReport): string {
  const maxPct = Math.max(2.0, ...tornado.rows.map((r) => Math.max(r.pessimisticBreachPct, r.optimisticBreachPct))) * 1.15;
  const xBase = 230 + (tornado.baselineBreachPct / maxPct) * 320;
  const [rrLow, rrHigh] = tornado.jointUncertainty.riskReductionInterval;
  const rows = tornado.rows
    .slice(0, 7)
    .map((r, i) => {
      const y = 34 + i * 26;
      const xOpt = 230 + (r.optimisticBreachPct / maxPct) * 320;
      const xPes = 230 + (r.pessimisticBreachPct / maxPct) * 320;
      const left = Math.min(xOpt, xPes);
      const width = Math.max(3, Math.abs(xPes - xOpt));
      const shortLbl = r.label.replace(/\s*\([^)]*\)\s*/g, '').slice(0, 32);
      return `<text x="222" y="${y + 4}" text-anchor="end" font-size="9" font-family="ui-monospace, Menlo, monospace" fill="#111110">${escapeHtml(shortLbl)}</text>
        <rect x="${left}" y="${y - 5}" width="${Math.max(1, xBase - left)}" height="10" fill="#166534"/>
        <rect x="${xBase}" y="${y - 5}" width="${Math.max(1, left + width - xBase)}" height="10" fill="#B45309"/>
        <text x="${left + width + 6}" y="${y + 4}" font-size="8.5" font-family="ui-monospace, Menlo, monospace" fill="#57534E">${r.optimisticBreachPct.toFixed(2)}%–${r.pessimisticBreachPct.toFixed(2)}% (${r.swingPp.toFixed(2)}pp)</text>`;
    })
    .join('');

  return `<svg viewBox="0 0 650 226" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Figure 4 Tornado &amp; Paired-World Monte Carlo Prior Sensitivity Analysis">
    <text x="230" y="14" font-family="ui-monospace, Menlo, monospace" font-size="8.2" fill="#57534E">SL5 P(Exfil)=${tornado.baselineBreachPct.toFixed(2)}% · Paired-World + Beta Exfil (N=${tornado.jointUncertainty.pairedWorlds}): Median ${tornado.jointUncertainty.medianRiskReduction}× [p5–p95: ${rrLow}×–${rrHigh}×]</text>
    <line x1="${xBase}" y1="22" x2="${xBase}" y2="212" stroke="#111110" stroke-width="1.2" stroke-dasharray="3 2"/>
    ${rows}
  </svg>`;
}

function main(): void {
  const root = process.cwd();
  const paperPath = path.join(root, 'PAPER.md');
  const resultsPath = path.join(root, 'paper/results.json');
  const outPath = path.join(root, 'submission/AEGIS-SL5-Monograph.html');

  const md = fs.readFileSync(paperPath, 'utf-8');
  const artifact = JSON.parse(fs.readFileSync(resultsPath, 'utf-8')) as PaperResultsArtifact;

  const bodyHtml = markdownToHtml(md);
  const fig1 = buildFig1ThirdPartyBlindSvg(artifact.thirdPartyBlindEval);
  const fig2 = buildFig2V10AblationSvg(artifact.v10Benchmark);
  const fig3 = buildFig3RedTeamSvg(artifact);
  const fig4 = buildFig4TornadoSvg(artifact.monteCarloSl5CaseStudy.tornadoSensitivity);

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AEGIS-SL5 Technical Monograph — Apart Research × SL5</title>
  <style>
    :root {
      --paper: #f7f6f2;
      --surface: #ffffff;
      --ink: #111110;
      --muted: #57534e;
      --subtle: #78716c;
      --border: #e3e0d8;
      --threat: #b91c1c;
      --navy: #1e3a5f;
      --ok: #166534;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 36px 24px 64px;
      background: var(--paper);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Helvetica Neue", Arial, sans-serif;
      font-size: 14.5px;
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
    }
    .monograph {
      max-width: 960px;
      margin: 0 auto;
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 48px 52px;
    }
    .banner {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      border-bottom: 2px solid var(--ink);
      padding-bottom: 10px;
      margin-bottom: 28px;
      font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
      font-size: 11px;
      color: var(--subtle);
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }
    h1, h2, h3, h4 {
      font-family: Georgia, "Iowan Old Style", "Palatino Linotype", serif;
      color: var(--ink);
      font-weight: 600;
      line-height: 1.25;
    }
    h1 { font-size: 27px; margin: 0 0 18px; }
    h2 { font-size: 19px; margin: 32px 0 12px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
    h3 { font-size: 15.5px; margin: 22px 0 8px; }
    p { margin: 0 0 12px; color: #1c1917; }
    ul, ol { margin: 0 0 14px; padding-left: 22px; }
    li { margin-bottom: 6px; }
    code {
      font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
      font-size: 12.2px;
      background: #f2f0ea;
      padding: 1px 4px;
      border-radius: 2px;
      color: var(--navy);
    }
    pre {
      background: #faf9f6;
      border: 1px solid var(--border);
      padding: 14px 16px;
      overflow-x: auto;
      font-size: 12px;
      line-height: 1.5;
      margin: 14px 0 18px;
    }
    pre code { background: none; padding: 0; color: var(--ink); }
    hr { border: 0; border-top: 1px solid var(--border); margin: 24px 0; }
    a { color: var(--navy); text-decoration: none; border-bottom: 1px solid #cbd5e1; }
    .table-wrap { overflow-x: auto; margin: 16px 0 20px; }
    table { width: 100%; border-collapse: collapse; font-size: 11.5px; }
    th {
      text-align: left;
      font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
      font-size: 10px;
      text-transform: uppercase;
      color: var(--subtle);
      border-bottom: 1.5px solid var(--ink);
      padding: 6px 6px;
      overflow-wrap: break-word;
    }
    td {
      border-bottom: 1px solid #edeae2;
      padding: 6px 6px;
      vertical-align: top;
      overflow-wrap: break-word;
    }
    td code {
      font-size: 10.5px;
      overflow-wrap: anywhere;
      word-break: break-word;
    }
    .figures-band {
      margin: 28px 0 32px;
      padding: 20px;
      background: #fcfbf8;
      border: 1px solid var(--border);
      page-break-inside: avoid;
    }
    .fig-grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 22px;
    }
    figure {
      margin: 0;
      padding: 14px 16px;
      background: #ffffff;
      border: 1px solid var(--border);
      page-break-inside: avoid;
    }
    figcaption {
      font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
      font-size: 10.5px;
      color: var(--subtle);
      margin-bottom: 8px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    figure svg { width: 100%; height: auto; display: block; }
    .provenance-footer {
      margin-top: 36px;
      padding-top: 14px;
      border-top: 1.5px solid var(--ink);
      font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
      font-size: 10.5px;
      color: var(--subtle);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 8px;
    }
    @page { size: A4; margin: 16mm 14mm; }
    @media print {
      body { background: #ffffff; padding: 0; font-size: 11.5pt; }
      .monograph { border: none; padding: 0; max-width: 100%; }
      .figures-band { background: #ffffff; }
    }
  </style>
</head>
<body>
  <article class="monograph">
    <div class="banner">
      <span>AEGIS-SL5 · Swiss Intelligence Monograph</span>
      <span>Apart Research × SL5 · Standalone Offline Edition</span>
    </div>

    ${bodyHtml}

    <section class="figures-band" aria-label="Reproducible Vector Figures">
      <h2>Appendix A — Inline Reproducible Vector Figures (Compiled from paper/results.json)</h2>
      <div class="fig-grid">
        <figure>
          <figcaption>Figure 1 · Headline Independent Third-Party Paraphrased Blind Benchmark (n=150, Frozen 6196c9d → V14 81b6114, Untuned Single Pass)</figcaption>
          ${fig1}
        </figure>
        <figure>
          <figcaption>Figure 2 · Structured Adversarial Stress Suite (n=224, Developer-Authored) — 5-Way Ablation (Symbolic vs. DeBERTa-FEVER-ANLI vs. Hybrid)</figcaption>
          ${fig2}
        </figure>
        <figure>
          <figcaption>Figure 3 · 68-Vector Adversarial Red-Team Family Breakdown (V14 Full 6-Gate Verifier)</figcaption>
          ${fig3}
        </figure>
        <figure>
          <figcaption>Figure 4 · Tornado One-Way &amp; Paired-World Monte Carlo (N=2,000 Shared-Prior + Illustrative Beta Exfil Priors) Sensitivity Analysis</figcaption>
          ${fig4}
        </figure>
      </div>
    </section>

    <footer class="provenance-footer">
      <span>Corpus Merkle Root: ${artifact.corpus.corpusMerkleRoot}</span>
      <span>Reproduced: ${artifact.reproducedAt} · Schema: ${artifact.schemaVersion}</span>
    </footer>
  </article>
</body>
</html>
`;

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, html, 'utf-8');
  process.stdout.write(
    `${JSON.stringify({
      status: 'BUILT_MONOGRAPH',
      outPath,
      bytes: Buffer.byteLength(html, 'utf-8'),
      externalNetworkDeps: 0,
      inlineSvgFigures: 4,
      corpusMerkleRoot: artifact.corpus.corpusMerkleRoot,
    })}\n`,
  );
}

main();
