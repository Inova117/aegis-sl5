import type { AtomicClaimInput, OperationalCapacity } from '../shared/types.js';
import { getArchitectureById } from '../engine/topology.js';
import { getIntelCorpusStore } from '../intel/corpus.js';
import { LlmClaimsResponseSchema } from './schemas.js';

export function buildGroundedLlmPrompt(rawText: string, architectureId: string, ocTier: OperationalCapacity): string {
  const corpus = getIntelCorpusStore();
  const arch = getArchitectureById(architectureId);
  const bm25 = corpus.searchBM25(rawText, { limit: 12 });

  const evidenceBlock = bm25
    .map(
      (h) =>
        `- ${h.evidence.id} [${h.evidence.source}] (${h.applicableLayers.join(',')}): ${h.evidence.title} — ${h.evidence.excerpt.slice(0, 180)}`,
    )
    .join('\n');

  const nodesBlock = arch.nodes.map((n) => `${n.id} (${n.layer}, ${n.label})`).join('; ');
  const edgesBlock = arch.edges.map((e) => `${e.source} -> ${e.target} [${e.techniqueIds.join(',')}]`).join('; ');

  return `You are AEGIS-SL5, a defensive nation-state threat modeling engine for frontier AI data centers (RAND SL1–SL5).
Analyze the following threat advisory for architecture "${arch.name}" (${arch.defaultModelParamsB}B ${arch.defaultPrecision} weights) under threat actor tier ${ocTier}.

STRICT VERIFIABILITY RULES:
1. Return ONLY valid JSON matching {"claims": [AtomicClaimInput, ...]}. Produce 4 to 7 atomic claims.
2. Every claim MUST cite real IDs from the verified evidence below (MITRE ATLAS AML.T*, MITRE ATT&CK T1*, CISA KEV/NVD CVE-*, or RAND-SL3/SL4/SL5/OC5). Never invent IDs.
3. For lateral movement claims, sourceNodeId and targetNodeId MUST use exact node IDs from the topology below.
4. For exfiltration claims, specify claimedExfilHours, claimedModelParamsB, claimedPrecision, and claimedExfilChannel from: INFINIBAND_RDMA_EGRESS, CHECKPOINT_CLOUD_MIRROR, HTTPS_COVERT_C2, DNS_TUNNELING, NVLINK_TELEMETRY_SIDECHANNEL, INSIDER_ENCRYPTED_NVME, API_LOGPROB_DISTILLATION, BMC_OOB_MANAGEMENT.
5. Target layers MUST be one of: L0_PHYSICAL, L1_SILICON_FABRIC, L2_ORCHESTRATION, L3_ML_WEIGHTS, L4_SUPPLY_HUMAN.

VERIFIED EVIDENCE RETRIEVED (BM25):
${evidenceBlock}

ACTIVE TOPOLOGY NODES:
${nodesBlock}

DIRECTED EDGES:
${edgesBlock}

RAW THREAT ADVISORY:
${rawText}`;
}

function extractJsonObject(raw: string): unknown {
  const trimmed = raw.trim();
  const fenceMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenceMatch ? fenceMatch[1].trim() : trimmed;
  const firstBrace = candidate.indexOf('{');
  const lastBrace = candidate.lastIndexOf('}');
  if (firstBrace === -1 || lastBrace === -1) {
    throw new Error('LLM output did not contain a JSON object');
  }
  return JSON.parse(candidate.slice(firstBrace, lastBrace + 1));
}

export async function callByokLlm(
  provider: 'openai' | 'anthropic' | 'gemini' | 'openrouter',
  apiKey: string,
  model: string,
  prompt: string,
): Promise<AtomicClaimInput[]> {
  let content = '';

  if (provider === 'openai' || provider === 'openrouter') {
    const endpoint =
      provider === 'openrouter'
        ? 'https://openrouter.ai/api/v1/chat/completions'
        : 'https://api.openai.com/v1/chat/completions';
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    };
    if (provider === 'openrouter') {
      headers['HTTP-Referer'] = 'https://apartresearch.com/';
      headers['X-Title'] = 'AEGIS-SL5 Threat Intelligence Engine';
    }
    const res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        model,
        temperature: 0.1,
        ...(provider === 'openai' ? { response_format: { type: 'json_object' } } : {}),
        messages: [
          { role: 'system', content: 'You output strict JSON only for defensive AI datacenter threat modeling.' },
          { role: 'user', content: prompt },
        ],
      }),
    });
    if (!res.ok) {
      throw new Error(
        `${provider === 'openrouter' ? 'OpenRouter' : 'OpenAI'} API HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`,
      );
    }
    const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
    content = data.choices?.[0]?.message?.content ?? '';
  } else if (provider === 'anthropic') {
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': apiKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model,
        max_tokens: 2400,
        temperature: 0.1,
        messages: [{ role: 'user', content: prompt }],
      }),
    });
    if (!res.ok) throw new Error(`Anthropic API HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
    const data = (await res.json()) as { content?: Array<{ text?: string }> };
    content = data.content?.map((c) => c.text ?? '').join('') ?? '';
  } else {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ role: 'user', parts: [{ text: prompt }] }],
        generationConfig: {
          temperature: 0.1,
          responseMimeType: 'application/json',
        },
      }),
    });
    if (!res.ok) throw new Error(`Gemini API HTTP ${res.status}: ${(await res.text()).slice(0, 200)}`);
    const data = (await res.json()) as { candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }> };
    content = data.candidates?.[0]?.content?.parts?.map((p) => p.text ?? '').join('') ?? '';
  }

  const parsedJson = extractJsonObject(content);
  const validated = LlmClaimsResponseSchema.parse(parsedJson);
  return validated.claims;
}
