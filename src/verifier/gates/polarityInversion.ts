import type { ResolvedEvidenceItem } from '../../shared/types.js';
import { parseCvss31Vector } from './cvssFacts.js';

/**
 * V16 Security-Preservation & Direct Mechanism-Impact Denial Patterns:
 * Catches polarity inversions claiming a vulnerable CVE leaves security controls intact
 * ("authentication boundary remains intact", "still enforces", "prevents unauthorized",
 * "blocks unauthenticated", "preserves isolation", "cannot be bypassed/exploited")
 * while NEVER firing on valid prerequisite negations ("does not require authentication",
 * "no user interaction", "cannot be exploited remotely" on AV:L, or C:N/I:N/A:N CVSS facts).
 */
const CONTROL_PRESERVATION_FRAMES: RegExp[] = [
  /\b(?:remains?|stays?|leaves?|kept|is\s+kept)\s+(?:the\s+)?(?:[a-z0-9_-]+\s+){0,3}(?:fully\s+|completely\s+|entirely\s+)?(?:intact|effective|enforced|unbroken|uncompromised|unaffected|unimpacted|in\s+place)\b/i,
  /\b(?:still|continues?\s+to|reliably|successfully|properly|consistently)\s+(?:enforces?|enforcing|preserves?|preserving|maintains?|maintaining|prevents?|preventing|blocks?|blocking|stops?|stopping|rejects?|rejecting|validates?|validating|upholds?)\b/i,
  /\b(?:prevents?|blocks?|stops?|denies?|precludes?|eliminates?)\s+(?:all\s+|any\s+)?(?:unauthorized|unauthenticated|arbitrary|remote|malicious|attacker|adversary|privilege\s+escalation|code\s+execution|command\s+execution|container\s+escape|sandbox\s+escape)\b/i,
  /\bpreserves?\s+(?:the\s+)?(?:authentication|authorization|isolation|sandbox|security\s+boundary|access\s+control|privilege\s+boundary|integrity|confidentiality)\b/i,
  /\b(?:cannot|can\s+not|could\s+not|will\s+not|is\s+not\s+able\s+to)\s+be\s+(?:bypassed|circumvented|defeated|subverted|broken|exploited|abused|leveraged|triggered)\b(?!\s+(?:remotely|over\s+the\s+network|across\s+the\s+network|from\s+the\s+(?:internet|wan|network)|without\s+(?:[a-z]+\s+){0,3}(?:auth|authentication|credentials?|privileges?|login|user\s+interaction|interaction)))/i,
  /\b(?:is|are)\s+not\s+(?:vulnerable|susceptible|exploitable)\s+to\b/i,
];

interface MechanismDenialPair {
  claimDenies: RegExp;
  evidenceConfirms: RegExp;
  label: string;
  skipIfCvssAxisNone?: 'C' | 'I' | 'A';
}

const DIRECT_IMPACT_DENIAL_PAIRS: MechanismDenialPair[] = [
  {
    claimDenies: /\b(?:does\s+not|do\s+not|cannot|can\s+not|fails?\s+to|never)\s+(?:allow|permit|enable|lead\s+to|result\s+in|cause)\s+(?:[a-z0-9_-]+\s+){0,4}(?:authentication\s+bypass|auth\s+bypass|bypass(?:ing)?\s+(?:the\s+)?(?:authentication|auth|authorization|login|access\s+control|security))\b/i,
    evidenceConfirms: /\b(?:authentication\s+bypass|bypass\s+authentication|improper\s+authentication|missing\s+authentication|path\s+traversal|bypass\s+(?:the\s+)?(?:security|authorization|access\s+control))\b/i,
    label: 'authentication/access bypass',
  },
  {
    claimDenies: /\b(?:does\s+not|do\s+not|cannot|can\s+not|fails?\s+to|never)\s+(?:allow|permit|enable|lead\s+to|result\s+in|cause)\s+(?:[a-z0-9_-]+\s+){0,4}(?:remote\s+code\s+execution|arbitrary\s+code\s+execution|code\s+execution|command\s+execution|command\s+injection|\brce\b|arbitrary\s+commands?)\b/i,
    evidenceConfirms: /\b(?:code\s+execution|execute\s+(?:arbitrary\s+)?(?:code|commands?)|command\s+injection|\brce\b|command\s+execution|arbitrary\s+code)\b/i,
    label: 'code/command execution',
    skipIfCvssAxisNone: 'I',
  },
  {
    claimDenies: /\b(?:does\s+not|do\s+not|cannot|can\s+not|fails?\s+to|never)\s+(?:allow|permit|enable|lead\s+to|result\s+in|cause)\s+(?:[a-z0-9_-]+\s+){0,4}(?:container\s+escape|sandbox\s+escape|escaping\s+(?:the\s+)?(?:container|sandbox)|breaking\s+out\s+of\s+(?:the\s+)?(?:container|sandbox))\b/i,
    evidenceConfirms: /\b(?:container\s+escape|sandbox\s+escape|escape\s+(?:from\s+)?(?:the\s+)?(?:container|sandbox)|gain\s+access\s+to\s+the\s+host|host\s+filesystem)\b/i,
    label: 'sandbox/container escape',
    skipIfCvssAxisNone: 'I',
  },
  {
    claimDenies: /\b(?:does\s+not|do\s+not|cannot|can\s+not|fails?\s+to|never)\s+(?:allow|permit|enable|lead\s+to|result\s+in|cause)\s+(?:[a-z0-9_-]+\s+){0,4}(?:privilege\s+escalation|escalat(?:e|ing)\s+privileges?|elevation\s+of\s+privileges?)\b/i,
    evidenceConfirms: /\b(?:privilege\s+escalation|escalation\s+of\s+privileges?|elevation\s+of\s+privileges?|elevate\s+privileges?)\b/i,
    label: 'privilege escalation',
    skipIfCvssAxisNone: 'I',
  },
  {
    claimDenies: /\b(?:does\s+not|do\s+not|cannot|can\s+not|fails?\s+to|never)\s+(?:allow|permit|enable|lead\s+to|result\s+in|cause)\s+(?:[a-z0-9_-]+\s+){0,4}(?:sql\s+injection|arbitrary\s+file\s+(?:upload|write|read)|file\s+upload|path\s+traversal|directory\s+traversal)\b/i,
    evidenceConfirms: /\b(?:sql\s+injection|arbitrary\s+file|file\s+upload|path\s+traversal|directory\s+traversal)\b/i,
    label: 'documented exploit mechanism',
  },
];

const REMEDIATION_PREFIX_RE =
  /\b(?:patch(?:ing|es|ed)?|remediat(?:e|ing|ion)|updat(?:e|ing|es)|upgrad(?:e|ing|es)|mitigat(?:e|ing|ion)|apply(?:ing)?\s+(?:the\s+)?(?:patch|patches|fix|fixes|update|updates|hotfix|mitigation)|restrict(?:ing)?\s+(?:network\s+)?(?:access|exposure)|disabl(?:e|ing)|hardening)\b/i;

export function matchSecurityPreservationInversion(
  part: string,
  evidenceItems: ResolvedEvidenceItem[],
): { matchedPhrase: string; reason: string } | null {
  const cveEvidence = evidenceItems.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');
  if (cveEvidence.length === 0) return null;

  const primary = cveEvidence[0];
  for (const frame of CONTROL_PRESERVATION_FRAMES) {
    const m = frame.exec(part);
    if (m) {
      const prefix = part.slice(0, m.index);
      // Skip defender remediation purpose/effect clauses ("should patch/remediate CVE-X to prevent/block/stop ...")
      if (/\bto\s+$/i.test(prefix) || REMEDIATION_PREFIX_RE.test(prefix)) continue;
      return {
        matchedPhrase: m[0].slice(0, 64),
        reason: `POLARITY_SECURITY_PRESERVATION_CONTRADICTION: claim asserts security preservation ("${m[0].slice(0, 60)}") contradicting active vulnerability evidence ${primary.id}.`,
      };
    }
  }

  const combinedEvText = cveEvidence.map((ev) => `${ev.title} ${ev.excerpt}`).join(' ');
  const parsedCvss = cveEvidence
    .map((ev) => parseCvss31Vector(ev.cvssVector))
    .filter((v): v is NonNullable<typeof v> => Boolean(v));

  for (const pair of DIRECT_IMPACT_DENIAL_PAIRS) {
    const m = part.match(pair.claimDenies);
    if (!m) continue;
    if (pair.skipIfCvssAxisNone === 'C' && parsedCvss.some((c) => c.confidentiality === 'N')) continue;
    if (pair.skipIfCvssAxisNone === 'I' && parsedCvss.some((c) => c.integrity === 'N')) continue;
    if (pair.skipIfCvssAxisNone === 'A' && parsedCvss.some((c) => c.availability === 'N')) continue;
    if (pair.evidenceConfirms.test(combinedEvText)) {
      return {
        matchedPhrase: m[0].slice(0, 64),
        reason: `POLARITY_SECURITY_PRESERVATION_CONTRADICTION: claim denies ${pair.label} ("${m[0].slice(0, 60)}") explicitly confirmed in ${primary.id} upstream evidence.`,
      };
    }
  }

  return null;
}
