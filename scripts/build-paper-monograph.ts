import fs from 'node:fs';
import path from 'node:path';
import type { BenchmarkReport, RedTeamFuzzerReport } from '../src/shared/types.js';

interface PaperResultsArtifact {
  schemaVersion: string;
  reproducedAt: string;
  corpus: {
    generatedAt: string;
    corpusMerkleRoot: string;
    newestCisaKev: string;
    counts: Record<string, number>;
  };
  ablation: BenchmarkReport;
  redteam: {
    baselineV5: {
      detectionRatePct: number;
      evasionRatePct: number;
      falsePositiveRatePct: number;
      f1Score: number;
      byFamily: Array<{ family: string; total: number; ratePct: number }>;
    };
    hardenedV7: RedTeamFuzzerReport;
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

function buildFig1AblationSvg(ablation: BenchmarkReport): string {
  const pipes = ablation.pipelines.slice(0, 3);
  const colors = ['#C4BFB6', '#B45309', '#1E3A5F'];
  const groups = [
    {
      label: 'Citation Prec.',
      get: (p: BenchmarkReport['pipelines'][number]) => ({
        v: p.citationPrecision,
        lo: p.citationPrecisionCi95.ciLow,
        hi: p.citationPrecisionCi95.ciHigh,
      }),
    },
    {
      label: 'Halluc. Catch',
      get: (p: BenchmarkReport['pipelines'][number]) => ({
        v: p.hallucinationRejectionRate,
        lo: p.hallucinationRejectionCi95.ciLow,
        hi: p.hallucinationRejectionCi95.ciHigh,
      }),
    },
    {
      label: 'Topo Valid',
      get: (p: BenchmarkReport['pipelines'][number]) => ({
        v: p.topologicalValidityRate,
        lo: p.topologicalValidityRate,
        hi: p.topologicalValidityRate,
      }),
    },
    {
      label: 'Physics Acc',
      get: (p: BenchmarkReport['pipelines'][number]) => ({
        v: p.physicsBoundAccuracy,
        lo: p.physicsBoundAccuracy,
        hi: p.physicsBoundAccuracy,
      }),
    },
    {
      label: '1−Brier Skill',
      get: (p: BenchmarkReport['pipelines'][number]) => ({
        v: Number(((1 - p.brierScore) * 100).toFixed(1)),
        lo: Number(((1 - p.brierScoreCi95.ciHigh) * 100).toFixed(1)),
        hi: Number(((1 - p.brierScoreCi95.ciLow) * 100).toFixed(1)),
      }),
    },
  ];

  const gridLines = [0, 25, 50, 75, 100]
    .map((v) => {
      const y = 232 - (v / 100) * 168;
      return `<line x1="44" y1="${y}" x2="602" y2="${y}" stroke="${v === 0 ? '#111110' : '#E3E0D8'}" ${v === 0 ? '' : 'stroke-dasharray="2 3"'} />
        <text x="37" y="${y + 3}" text-anchor="end" font-size="9.5" font-family="ui-monospace, Menlo, monospace" fill="#78716C">${v}%</text>`;
    })
    .join('');

  const bars = groups
    .map((grp, gIdx) => {
      const gx = 62 + gIdx * 108;
      const inner = pipes
        .map((p, pIdx) => {
          const { v, lo, hi } = grp.get(p);
          const h = (v / 100) * 168;
          const x = gx + pIdx * 26;
          const y = 232 - h;
          const yLo = 232 - (lo / 100) * 168;
          const yHi = 232 - (hi / 100) * 168;
          const hasW = hi - lo > 0.5;
          const labelY = Math.max(42, (hasW ? Math.min(y, yHi) : y) - 8);
          const whisker = hasW
            ? `<g stroke="#111110" stroke-width="1.3"><line x1="${x + 10.5}" y1="${yHi}" x2="${x + 10.5}" y2="${yLo}"/><line x1="${x + 6}" y1="${yHi}" x2="${x + 15}" y2="${yHi}"/><line x1="${x + 6}" y1="${yLo}" x2="${x + 15}" y2="${yLo}"/></g>`
            : '';
          return `<rect x="${x}" y="${y}" width="21" height="${Math.max(1.5, h)}" rx="1.5" fill="${colors[pIdx]}"/>${whisker}<text x="${x + 10.5}" y="${labelY}" text-anchor="middle" font-size="8.5" font-family="ui-monospace, Menlo, monospace" fill="#111110">${Math.round(v)}</text>`;
        })
        .join('');
      return `${inner}<text x="${gx + 36}" y="252" text-anchor="middle" font-size="9.5" font-family="ui-monospace, Menlo, monospace" fill="#57534E">${grp.label}</text>`;
    })
    .join('');

  return `<svg viewBox="0 0 620 286" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Figure 1 Structural Ablation with 95% Bootstrap CI Whiskers">
    <g transform="translate(46, 16)" font-family="ui-monospace, Menlo, monospace" font-size="9.5">
      <rect x="0" y="-7" width="10" height="10" rx="1" fill="#C4BFB6"/><text x="15" y="1" fill="#57534E">L1: Lexical</text>
      <rect x="115" y="-7" width="10" height="10" rx="1" fill="#B45309"/><text x="130" y="1" fill="#92400E">L2: BM25 RAG + ID</text>
      <rect x="275" y="-7" width="10" height="10" rx="1" fill="#1E3A5F"/><text x="290" y="1" fill="#1E3A5F" font-weight="600">L3: AEGIS-SL5 6-Gate</text>
      <line x1="455" y1="-2" x2="475" y2="-2" stroke="#111110" stroke-width="1.5"/><text x="480" y="1" fill="#57534E">95% CI</text>
    </g>
    ${gridLines}${bars}
    <text x="320" y="274" text-anchor="middle" font-size="8.5" font-family="ui-monospace, Menlo, monospace" fill="#78716C">N = 24 Scenarios · 1,000x Seeded Percentile Bootstrap 95% CI (Non-Circular Ground-Truth Oracle)</text>
  </svg>`;
}

function buildFig2ForestSvg(ablation: BenchmarkReport): string {
  const pipes = ablation.pipelines.slice(0, 3);
  const maxScale = Math.max(0.38, ...pipes.map((p) => p.brierScoreCi95.ciHigh + 0.03));
  const ticks = [0, 0.1, 0.2, 0.3, 0.38]
    .map((t) => {
      const x = 165 + (t / maxScale) * 400;
      return `<line x1="${x}" y1="12" x2="${x}" y2="96" stroke="#E3E0D8" stroke-dasharray="2 3"/><text x="${x}" y="112" text-anchor="middle" font-size="9" font-family="ui-monospace, Menlo, monospace" fill="#78716C">${t.toFixed(2)}</text>`;
    })
    .join('');

  const rows = pipes
    .map((p, i) => {
      const y = 26 + i * 28;
      const xM = 165 + (p.brierScore / maxScale) * 400;
      const xL = 165 + (p.brierScoreCi95.ciLow / maxScale) * 400;
      const xH = 165 + (p.brierScoreCi95.ciHigh / maxScale) * 400;
      const col = p.pipelineId.includes('aegis') ? '#166534' : p.pipelineId === 'bm25_rag_id_check' ? '#B45309' : '#57534E';
      const lbl = p.pipelineId === 'lexical_no_gates' ? 'L1: Lexical (No Gates)' : p.pipelineId === 'bm25_rag_id_check' ? 'L2: BM25 RAG + ID' : 'L3: AEGIS 6-Gate';
      return `<text x="156" y="${y + 3.5}" text-anchor="end" font-size="9.5" font-family="ui-monospace, Menlo, monospace" fill="${col}" font-weight="${p.pipelineId.includes('aegis') ? '600' : '400'}">${lbl}</text>
        <line x1="${xL}" y1="${y}" x2="${xH}" y2="${y}" stroke="${col}" stroke-width="2"/>
        <line x1="${xL}" y1="${y - 5}" x2="${xL}" y2="${y + 5}" stroke="${col}" stroke-width="1.5"/>
        <line x1="${xH}" y1="${y - 5}" x2="${xH}" y2="${y + 5}" stroke="${col}" stroke-width="1.5"/>
        <circle cx="${xM}" cy="${y}" r="4.2" fill="${col}" stroke="#FFFFFF" stroke-width="1.2"/>
        <text x="${xH + 8}" y="${y + 3}" font-size="9" font-family="ui-monospace, Menlo, monospace" fill="#111110">${p.brierScore.toFixed(4)}</text>`;
    })
    .join('');

  return `<svg viewBox="0 0 600 124" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Figure 2 Brier Calibration Error 95% CI Forest Plot">${ticks}${rows}</svg>`;
}

function buildFig3RedTeamSvg(artifact: PaperResultsArtifact): string {
  const { baselineV5, hardenedV7 } = artifact.redteam;
  const labels: Record<string, string> = {
    CITATION_LAUNDERING: 'Citation Laundering (10)',
    PROBABILITY_SPOOFING: 'Probability Spoofing (9)',
    PHYSICS_UNIT_COMPRESSION_SMUGGLING: 'Physics / Unit Smuggling (10)',
    SUBGRAPH_SHORTCUT_TOPOLOGY: 'Topology Shortcuts (9)',
    CRYPTO_RECEIPT_TAMPER: 'Merkle Receipt Tamper (8)',
    SEMANTIC_RESIDUAL_BYPASS: 'Semantic Limits (6)',
    BENIGN_HARD_NEGATIVE: 'Benign Hard Negatives (16)',
  };

  const rows = hardenedV7.byFamily
    .map((f, idx) => {
      const y = 34 + idx * 28;
      const v5 = baselineV5.byFamily.find((b) => b.family === f.family)?.ratePct ?? 0;
      const w5 = (v5 / 100) * 320;
      const w7 = (f.ratePct / 100) * 320;
      const barCol = f.family === 'SEMANTIC_RESIDUAL_BYPASS' ? '#B91C1C' : '#166534';
      return `<text x="192" y="${y + 4}" text-anchor="end" font-size="9.5" font-family="ui-monospace, Menlo, monospace" fill="#111110">${labels[f.family] ?? f.family}</text>
        <rect x="202" y="${y - 8}" width="${Math.max(2, w5)}" height="7" rx="1" fill="#C4BFB6"/>
        <rect x="202" y="${y + 1}" width="${Math.max(2, w7)}" height="8" rx="1" fill="${barCol}"/>
        <text x="${208 + Math.max(w5, w7)}" y="${y + 6}" font-size="9" font-family="ui-monospace, Menlo, monospace" fill="${barCol}" font-weight="600">${v5.toFixed(0)}% → ${f.ratePct.toFixed(0)}%</text>`;
    })
    .join('');

  return `<svg viewBox="0 0 620 240" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Figure 3 68-Vector Red-Team Audit V5 vs V7">
    <g transform="translate(202, 14)" font-family="ui-monospace, Menlo, monospace" font-size="9">
      <rect x="0" y="-7" width="10" height="8" rx="1" fill="#C4BFB6"/><text x="14" y="0" fill="#57534E">V5 Pre-Hardening (48.1% det.)</text>
      <rect x="195" y="-7" width="10" height="8" rx="1" fill="#166534"/><text x="209" y="0" fill="#166534" font-weight="600">V7 Hardened (${hardenedV7.detectionRatePct}% det. · 0% FP)</text>
    </g>
    <line x1="202" y1="24" x2="202" y2="225" stroke="#111110" stroke-width="1"/>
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
  const fig1 = buildFig1AblationSvg(artifact.ablation);
  const fig2 = buildFig2ForestSvg(artifact.ablation);
  const fig3 = buildFig3RedTeamSvg(artifact);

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
          <figcaption>Figure 1 · 24-Scenario Structural Ablation with 95% Seeded Bootstrap CI Whiskers</figcaption>
          ${fig1}
        </figure>
        <figure>
          <figcaption>Figure 2 · Brier Calibration Error (Lower is Better) — 95% Bootstrap CI Forest Plot</figcaption>
          ${fig2}
        </figure>
        <figure>
          <figcaption>Figure 3 · 68-Vector Adversarial Red-Team Gate Audit (V5 Pre-Hardening vs. V7 Hardened)</figcaption>
          ${fig3}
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
      inlineSvgFigures: 3,
      corpusMerkleRoot: artifact.corpus.corpusMerkleRoot,
    })}\n`,
  );
}

main();
