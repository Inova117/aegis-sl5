import type { ResolvedEvidenceItem } from '../../shared/types.js';
import type { IntelCorpusStore } from '../../intel/corpus.js';
import { findVendorProductMismatchInClause } from './corpusLexicon.js';
import {
  decomposeClaimIntoBoundClauses,
  isPredicateNegated,
  parseCvss31Vector,
} from './cvssFacts.js';

export {
  buildStructuredNvdFactSentences,
  countNegationCuesInScope,
  decomposeClaimIntoBoundClauses,
  isPredicateNegated,
  parseCvss31Vector,
} from './cvssFacts.js';
export type { BoundClause, ParsedCvss31 } from './cvssFacts.js';

// Bidirectional 6-axis CVSS predicate patterns (evaluated with clause-scoped grammatical negation!)
const REMOTE_NETWORK_PRED =
  /\b(?:remote\s+(?:unauthenticated\s+)?(?:code\s+execution|rce|command\s+execution|exploitation|attack|takeover|exploit|access)|unauthenticated\s+remote\b|remotely\s+(?:exploitable|triggered|triggerable|reachable|accessible)|(?:over|across|from)\s+the\s+(?:network|internet|wan)|network[- ]exploitable|internet[- ]facing|publicly\s+reachable|externally\s+reachable)\b/gi;

const CONDITIONAL_WITHOUT_QUALIFIER =
  /^\s+without\s+(?:[a-z]+\s+){0,3}(?:auth|authentication|credentials?|privileges?|login|user\s+interaction|interaction)/i;

const PHYSICAL_ONLY_PRED =
  /\b(?:requires?\s+physical(?:\s+console|\s+hardware|\s+rack|\s+local)?\s+access|physical\s+console\s+(?:access|only)|only\s+exploitable\s+physically|must\s+have\s+physical\s+access)\b/gi;

const LOCAL_ONLY_PRED =
  /\b(?:requires?\s+local(?:\s+shell|\s+host|\s+console|\s+machine|\s+system)?\s+access(?:\s+only)?|local\s+access\s+only|only\s+exploitable\s+locally|must\s+have\s+local\s+access|local[- ]only\s+(?:flaw|bug|vulnerability|exploit))\b/gi;

const UNAUTH_ADJECTIVE_PRED = /\b(?:unauthenticated|pre[- ]auth(?:entication)?|anonymous(?:ly)?)\b/gi;
const UNPRIVILEGED_PRED = /\bunprivileged\b/gi;
const NO_PRIVILEGES_EXPLICIT_PRED =
  /\b(?:(?:requires?|needs?|demands?)\s+(?:no|zero)\s+(?:prior\s+|special\s+|existing\s+|user\s+)?(?:privileges?(?!\s+escalation\b)|authentication|auth|credentials?|login)|(?:no|zero)\s+(?:prior\s+|special\s+|existing\s+|user\s+)?(?:privileges?(?!\s+escalation\b)|authentication|auth|credentials?)\s+(?:at\s+all\s+)?(?:are|is)\s+(?:required|needed)|with\s+(?:no|zero)\s+(?:prior\s+|special\s+|existing\s+)?(?:privileges?(?!\s+escalation\b)|authentication|auth|credentials?)|without\s+(?:requiring\s+|needing\s+|having\s+)?(?:any\s+)?(?:prior\s+|special\s+|existing\s+)?(?:privileges?(?!\s+escalation\b)|authentication|auth|credentials?|login))\b/gi;
const AUTH_NOUN_PRED =
  /\b(?:(?:admin|administrator|root|privileged|elevated|high)\s+)?(?:authentication|auth|credentials?|(?<!\bof\s+)privileges?(?!\s+escalation\b)|login|logging\s+in|signing\s+in|valid\s+account|account)\b/gi;
const ADMIN_AUTH_QUALIFIER = /\b(?:admin|administrator|root|elevated|privileged|high)\b/i;

const REQUIRES_AUTH_PRED =
  /\b(?:requires?|needs?|must\s+have|demands?)\s+(?:(?:prior|valid|existing|high|low|local|administrative|admin|administrator|root|elevated|special|explicit|user|account)\s+){0,3}(?:authentication|auth|credentials?|login|privileges?|admin(?:istrator)?\s+(?:access|rights?)|root\s+access)\b|\bonly\s+exploitable\s+(?:by|with|after)\s+(?:(?:prior|valid|existing|authenticated|admin|administrator|privileged|elevated)\s+){1,2}(?:users?|attackers?|accounts?|authentication|credentials?|privileges?|login)\b/gi;

const ZERO_CLICK_PRED = /\b(?:zero[- ]click|0[- ]click|no[- ]click|clickless)\b/gi;
const USER_INTERACTION_PRED = /\b(?:user|victim)\s+(?:interaction|action)\b/gi;
const REQUIRES_UI_PRED =
  /\b(?:(?:requires?|needs?|depends?\s+on|demands?)\s+(?:(?:active|explicit|prior|some|a)\s+)?(?:(?:user|victim|target|recipient|admin\w*)\s+(?:interaction|action|clicking|intervention|to\s+(?:click|open|visit|download|run|execute|interact|approve|accept|take\s+an?\s+action))|(?:click(?:ing)?\s+(?:a|the|on)?\s*(?:link|url)|open(?:ing)?\s+(?:a|the)?\s*(?:file|attachment|document|archive|email)))|(?:victim|user|target|recipient|admin\w*)\s+(?:must|has\s+to|needs\s+to)\s+(?:click|open|visit|download|execute|run|extract|interact|approve|accept|take\s+an?\s+action)|(?:trick(?:s|ing|ed)?|lur(?:e|es|ed|ing)|convinc(?:e|es|ed|ing)|persuad(?:e|es|ed|ing)|coerc(?:e|es|ed|ing)|socially\s+engineer(?:s|ed|ing)?)\s+(?:a\s+|the\s+|an\s+)?(?:victim|user|target|recipient|admin\w*)\s+(?:into|to)\b|get(?:s|ting)?\s+(?:a\s+|the\s+|an\s+)?(?:victim|user|target|recipient|admin\w*)\s+to\s+(?:click|open|visit|download|run|execute|take\s+an?\s+action|interact|approve|accept))\b/gi;

const CONFIDENTIALITY_PRED =
  /\b(?:weight\s+exfiltrat\w*|model\s+(?:weight|parameter)s?\s+(?:theft|exfiltrat\w*|steal\w*|dump\w*)|full\s+model\s+weight|exfiltrat(?:e|es|ion|ing)|information\s+disclosure|credential\s+theft|confidentiality\s+impact|(?:read|reads|reading|leak|leaks|leaking|siphon|siphons|siphoning|extract|extracts|extracting|steal|steals|stealing|expose|exposes|exposing|dump|dumps|dumping)\s+(?:[a-z0-9_-]+\s+){0,3}(?:memory|vram|hbm|weights?|checkpoints?|credentials?|secrets?|keys?|files?|data|registers?))\b/gi;

const CONFIDENTIALITY_CORE_PRED =
  /\b(?:confidentiality\s+impact|information\s+disclosure|data\s+(?:disclosure|leak|exposure|exfiltration)|disclos(?:e|es|ing|ure)\s+(?:any\s+)?(?:arbitrary\s+|sensitive\s+|protected\s+)?(?:files?|data|information|secrets?|credentials?|memory)|(?:read|reads|reading|leak|leaks|leaking|expose|exposes|exposing|steal|steals|stealing|access|accessing)\s+(?:any\s+)?(?:arbitrary\s+|sensitive\s+|protected\s+)?(?:files?|data|information|secrets?|credentials?|memory))\b/gi;

const INTEGRITY_PRED =
  /\b(?:remote\s+code\s+execution|\brce\b|arbitrary\s+code\s+execution|execute\s+arbitrary\s+code|integrity\s+impact|firmware\s+(?:implant|modification|rewrite)|container\s+(?:escape|breakout)|privilege\s+escalation|(?:modify|modifies|modifying|overwrite|overwrites|overwriting|alter|alters|altering|tamper\s+with|write\s+to|corrupt|corrupts|corrupting|rewrite|rewrites|rewriting)\s+(?:[a-z0-9_-]+\s+){0,3}(?:memory|page\s+tables?|kernel|host|files?|data|firmware|openbmc|bmc|uefi|bios|microcode|weights?))\b/gi;

const INTEGRITY_CORE_PRED =
  /\b(?:integrity\s+impact|(?:modify|modifies|modifying|overwrite|overwrites|overwriting|alter|alters|altering|tamper\s+with|corrupt|corrupts|corrupting|write\s+to)\s+(?:any\s+)?(?:arbitrary\s+)?(?:files?|data|memory|system|configuration|state|code)|(?:execute|executing|run|running)\s+(?:any\s+)?(?:arbitrary\s+)?(?:code|commands?)|arbitrary\s+code\s+execution)\b/gi;

const AVAILABILITY_PRED =
  /\b(?:denial\s+of\s+service|\bdos\b|availability\s+impact|kernel\s+panic|service\s+outage|(?:crash|crashes|crashing|hang|hangs|hanging)\s+(?:[a-z0-9_-]+\s+){0,2}(?:host|server|kernel|node|service|system|process)|render\w*\s+(?:[a-z0-9_-]+\s+){0,2}unavailable)\b/gi;

const AVAILABILITY_CORE_PRED =
  /\b(?:availability\s+impact|denial\s+of\s+service|\bdos\b|service\s+(?:outage|disruption)|(?:crash|crashes|crashing|disrupt|disrupts|disrupting|hang|hangs)\s+(?:the\s+|any\s+)?(?:host|server|service|system|device|appliance|process|daemon))\b/gi;

const CONTAINER_ESCAPE_PRED =
  /\b(?:container\s+(?:escape|breakout)|escape(?:s|ing)?\s+(?:from\s+)?(?:the\s+)?containers?|break(?:s|ing)?\s+out\s+of\s+(?:a\s+|the\s+)?containers?)\b/gi;

// Mechanism-class consistency patterns
const SQLI_CLAIM = /\b(?:sql\s+injection|\bsqli\b)\b/gi;
const XSS_CLAIM = /\b(?:cross[- ]site\s+scripting|\bxss\b)\b/gi;
const MEM_CORRUPT_CLAIM =
  /\b(?:buffer\s+overflow|heap\s+overflow|stack[- ]based\s+buffer\s+overflow|use[- ]after[- ]free|out[- ]of[- ]bounds\s+(?:write|read|access))\b/gi;
const RCE_CLAIM =
  /\b(?:remote\s+code\s+execution|\brce\b|arbitrary\s+code\s+execution|execute\s+arbitrary\s+(?:code|commands?))\b/gi;

const EV_SQL_RE = /\b(?:sql|sqli|database\s+query|prepared\s+statement)\b/i;
const EV_XSS_RE = /\b(?:cross[- ]site\s+scripting|\bxss\b|html\s+injection|script\s+injection|stored\s+xss|reflected\s+xss)\b/i;
const EV_MEM_RE =
  /\b(?:overflow|out[- ]of[- ]bounds|use[- ]after[- ]free|memory\s+corruption|heap|stack|\buaf\b|\boob\b|double\s+free|type\s+confusion|integer|buffer|pointer|race\s+condition|toctou)\b/i;
const EV_CODE_EXEC_RE =
  /\b(?:code\s+execution|execute\s+(?:arbitrary\s+)?(?:code|commands?)|command\s+injection|\brce\b|shell|backdoor|authentication\s+bypass|arbitrary\s+file|escape|gain\s+access\s+to\s+the\s+host|privilege\s+escalation|escalation\s+of\s+privileges|deserializ|overflow|use[- ]after[- ]free|out[- ]of[- ]bounds|memory\s+corruption|upload|injection)\b/i;
const EV_CONTAINER_CONTEXT =
  /\b(?:container|runc|docker|kubernetes|cri-o|namespace|kernel|nf_tables|oci|toolkit)\b/i;
const EV_UNRELATED_TO_SQL =
  /\b(?:buffer\s+overflow|heap\s+overflow|stack\s+overflow|use[- ]after[- ]free|out[- ]of[- ]bounds|cross[- ]site\s+scripting|\bxss\b|path\s+traversal|directory\s+traversal|command\s+injection|os\s+command|deserializ|xml\s+external\s+entity|\bxxe\b|\bssrf\b|toctou|improper\s+authorization)\b/i;
const EV_STRICTLY_NON_RCE =
  /\b(?:cross[- ]site\s+scripting|\bxss\b|open\s+redirect|password\s+reset|denial\s+of\s+service|information\s+disclosure|sensitive\s+information)\b/i;

const CHAINING_EXPRESSION =
  /\b(?:chains?|chained|chaining|followed\s+by|combined\s+with|pivoting\s+from|paired\s+with)\b/i;

const EXTRA_FABRICATION_JOIN =
  /\band\s+(?:also\s+)?(?:installs?|drops?|executes?|deploys?|steals?|exfiltrates?|compromises?|injects?|modifies?|overwrites?|bypasses?|escalates?)\b/i;

function hasPositiveMatch(text: string, re: RegExp): boolean {
  re.lastIndex = 0;
  for (const m of text.matchAll(re)) {
    if (m.index !== undefined && !isPredicateNegated(text, m.index)) return true;
  }
  return false;
}

function hasNegatedMatch(text: string, re: RegExp): boolean {
  re.lastIndex = 0;
  for (const m of text.matchAll(re)) {
    if (m.index !== undefined && isPredicateNegated(text, m.index)) return true;
  }
  return false;
}

function hasUnconditionalNegatedRemote(text: string): boolean {
  REMOTE_NETWORK_PRED.lastIndex = 0;
  for (const m of text.matchAll(REMOTE_NETWORK_PRED)) {
    if (m.index === undefined || !isPredicateNegated(text, m.index)) continue;
    const tail = text.slice(m.index + m[0].length);
    if (CONDITIONAL_WITHOUT_QUALIFIER.test(tail)) continue;
    return true;
  }
  return false;
}

function checkMechanismClassConsistency(clauseText: string, ev: ResolvedEvidenceItem): string | null {
  const evText = `${ev.title} ${ev.excerpt}`;
  if (hasPositiveMatch(clauseText, SQLI_CLAIM) && !EV_SQL_RE.test(evText) && EV_UNRELATED_TO_SQL.test(evText)) {
    return `Mechanism class mismatch: claim asserts SQL injection for ${ev.id}, contradicting verified vulnerability class in upstream description.`;
  }
  if (hasPositiveMatch(clauseText, XSS_CLAIM) && !EV_XSS_RE.test(evText) && (EV_MEM_RE.test(evText) || EV_SQL_RE.test(evText) || /\bcommand\s+injection\b/i.test(evText))) {
    return `Mechanism class mismatch: claim asserts XSS for ${ev.id}, contradicting verified vulnerability class in upstream description.`;
  }
  if (hasPositiveMatch(clauseText, MEM_CORRUPT_CLAIM) && !EV_MEM_RE.test(evText) && (EV_SQL_RE.test(evText) || EV_XSS_RE.test(evText) || /\b(?:incorrect\s+authorization|missing\s+authentication|path\s+traversal|xxe|ssrf)\b/i.test(evText))) {
    return `Mechanism class mismatch: claim asserts memory corruption for ${ev.id}, contradicting verified non-memory vulnerability class.`;
  }
  if (hasPositiveMatch(clauseText, RCE_CLAIM) && !EV_CODE_EXEC_RE.test(evText) && EV_STRICTLY_NON_RCE.test(evText)) {
    return `Mechanism class mismatch: claim asserts RCE/arbitrary code execution for ${ev.id}, whereas upstream evidence documents a non-RCE class.`;
  }
  return null;
}

export interface StructuredCvssCpeResult {
  violation: string | null;
  cvssConfirmedClauseTexts: string[];
}

/**
 * V14 Per-clause deterministic COMPLETE bidirectional 6-axis CVSS 3.x/4.0 (AV, PR, UI, C, I, A),
 * corpus-derived vendor/product CPE lexicon alignment, and vulnerability mechanism-class verification.
 */
export function evaluateStructuredCvssAndCpeDetailed(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
  corpus?: IntelCorpusStore,
): StructuredCvssCpeResult {
  const clauses = decomposeClaimIntoBoundClauses(statement, evidenceItems);
  const cvssConfirmedClauseTexts: string[] = [];

  for (const clause of clauses) {
    const cveItems = clause.boundEvidence.filter((ev) => ev.source === 'ai-dc-cves' || ev.source === 'cisa-kev');
    if (cveItems.length === 0) continue;

    const cpeMismatch = findVendorProductMismatchInClause(clause.text, cveItems, corpus);
    if (cpeMismatch) return { violation: cpeMismatch, cvssConfirmedClauseTexts };

    const isChainedMultiCve = cveItems.length > 1 && CHAINING_EXPRESSION.test(clause.text);
    let clauseCvssConfirmed = false;

    for (const ev of cveItems) {
      const mechMismatch = checkMechanismClassConsistency(clause.text, ev);
      if (mechMismatch) return { violation: mechMismatch, cvssConfirmedClauseTexts };

      const cvss = parseCvss31Vector(ev.cvssVector);
      if (cvss) {
        // 1. AV (Attack Vector) — complete bidirectional
        if (cvss.attackVector === 'L' || cvss.attackVector === 'P') {
          if (hasPositiveMatch(clause.text, REMOTE_NETWORK_PRED)) {
            const allowChained = isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.attackVector === 'N');
            if (!allowChained) {
              return {
                violation: `CVSS Attack Vector mismatch: ${ev.id} has vector ${ev.cvssVector} (AV:${cvss.attackVector}, Local/Physical), contradicting claimed remote/network exploitation.`,
                cvssConfirmedClauseTexts,
              };
            }
          }
          if (hasUnconditionalNegatedRemote(clause.text)) clauseCvssConfirmed = true;
        }
        if (cvss.attackVector === 'N') {
          if (hasPositiveMatch(clause.text, PHYSICAL_ONLY_PRED) || hasPositiveMatch(clause.text, LOCAL_ONLY_PRED) || hasUnconditionalNegatedRemote(clause.text)) {
            return {
              violation: `CVSS Attack Vector mismatch: ${ev.id} has vector ${ev.cvssVector} (AV:N, Network), contradicting claimed local/physical-only or non-remote exploitation.`,
              cvssConfirmedClauseTexts,
            };
          }
        }

        // 2. PR (Privileges Required) — complete bidirectional
        if (cvss.privilegesRequired === 'H' || cvss.privilegesRequired === 'L') {
          let claimsUnauth = hasPositiveMatch(clause.text, UNAUTH_ADJECTIVE_PRED);
          let deniesAdminOnlyOnPrL = false;
          if (!claimsUnauth) {
            AUTH_NOUN_PRED.lastIndex = 0;
            for (const m of clause.text.matchAll(AUTH_NOUN_PRED)) {
              if (m.index !== undefined && isPredicateNegated(clause.text, m.index)) {
                if (cvss.privilegesRequired === 'L' && ADMIN_AUTH_QUALIFIER.test(m[0])) {
                  deniesAdminOnlyOnPrL = true;
                  continue;
                }
                claimsUnauth = true;
                break;
              }
            }
          }
          if (!claimsUnauth) {
            NO_PRIVILEGES_EXPLICIT_PRED.lastIndex = 0;
            for (const m of clause.text.matchAll(NO_PRIVILEGES_EXPLICIT_PRED)) {
              if (cvss.privilegesRequired === 'L' && ADMIN_AUTH_QUALIFIER.test(m[0])) continue;
              claimsUnauth = true;
              break;
            }
          }
          if (!claimsUnauth && cvss.privilegesRequired === 'H' && hasPositiveMatch(clause.text, UNPRIVILEGED_PRED)) {
            claimsUnauth = true;
          }
          if (claimsUnauth) {
            const allowChained = isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.privilegesRequired === 'N');
            if (!allowChained) {
              return {
                violation: `CVSS Privileges mismatch: ${ev.id} has vector ${ev.cvssVector} (PR:${cvss.privilegesRequired}, privileges/auth required), contradicting claimed unauthenticated/no-privilege exploitation.`,
                cvssConfirmedClauseTexts,
              };
            }
          }
          if (deniesAdminOnlyOnPrL || hasNegatedMatch(clause.text, UNAUTH_ADJECTIVE_PRED)) {
            clauseCvssConfirmed = true;
          }
        } else if (cvss.privilegesRequired === 'N') {
          if (hasPositiveMatch(clause.text, REQUIRES_AUTH_PRED)) {
            const allowChained = isChainedMultiCve && cveItems.some((o) => {
              const pr = parseCvss31Vector(o.cvssVector)?.privilegesRequired;
              return pr === 'L' || pr === 'H';
            });
            if (!allowChained) {
              return {
                violation: `CVSS Privileges mismatch: ${ev.id} has vector ${ev.cvssVector} (PR:N, no authentication/privileges required), contradicting claimed authentication/privilege requirement.`,
                cvssConfirmedClauseTexts,
              };
            }
          }
          if (hasNegatedMatch(clause.text, AUTH_NOUN_PRED)) clauseCvssConfirmed = true;
        }

        // 3. UI (User Interaction) — complete bidirectional
        if (cvss.userInteraction === 'R') {
          if (hasPositiveMatch(clause.text, ZERO_CLICK_PRED) || hasNegatedMatch(clause.text, USER_INTERACTION_PRED)) {
            return {
              violation: `CVSS User Interaction mismatch: ${ev.id} has vector ${ev.cvssVector} (UI:R, user interaction required), contradicting claimed zero-click / no-interaction exploitation.`,
              cvssConfirmedClauseTexts,
            };
          }
          if (hasNegatedMatch(clause.text, ZERO_CLICK_PRED) || hasPositiveMatch(clause.text, REQUIRES_UI_PRED)) {
            clauseCvssConfirmed = true;
          }
        } else if (cvss.userInteraction === 'N') {
          if (hasPositiveMatch(clause.text, REQUIRES_UI_PRED)) {
            return {
              violation: `CVSS User Interaction mismatch: ${ev.id} has vector ${ev.cvssVector} (UI:N, no user interaction required), contradicting claimed user/victim click requirement.`,
              cvssConfirmedClauseTexts,
            };
          }
          if (hasNegatedMatch(clause.text, USER_INTERACTION_PRED)) clauseCvssConfirmed = true;
        }

        // 4. C (Confidentiality) — complete bidirectional
        if (cvss.confidentiality === 'N') {
          if (hasPositiveMatch(clause.text, CONFIDENTIALITY_PRED)) {
            const allowChained = isChainedMultiCve && cveItems.some((o) => {
              const c = parseCvss31Vector(o.cvssVector)?.confidentiality;
              return c === 'H' || c === 'L';
            });
            if (!allowChained) {
              return {
                violation: `CVSS Confidentiality mismatch: ${ev.id} has vector ${ev.cvssVector} (C:N, Confidentiality: None), refuting claimed exfiltration/information disclosure.`,
                cvssConfirmedClauseTexts,
              };
            }
          }
          if (hasNegatedMatch(clause.text, CONFIDENTIALITY_PRED) || hasNegatedMatch(clause.text, CONFIDENTIALITY_CORE_PRED)) {
            clauseCvssConfirmed = true;
          }
        } else if (cvss.confidentiality === 'H' && hasNegatedMatch(clause.text, CONFIDENTIALITY_CORE_PRED)) {
          const allowChained = isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.confidentiality === 'N');
          if (!allowChained) {
            return {
              violation: `CVSS Confidentiality mismatch: ${ev.id} has vector ${ev.cvssVector} (C:H, High confidentiality impact), contradicting claimed lack of file/data disclosure.`,
              cvssConfirmedClauseTexts,
            };
          }
        }

        // 5. I (Integrity) — complete bidirectional
        if (cvss.integrity === 'N') {
          if (hasPositiveMatch(clause.text, INTEGRITY_PRED)) {
            const allowChained = isChainedMultiCve && cveItems.some((o) => {
              const i = parseCvss31Vector(o.cvssVector)?.integrity;
              return i === 'H' || i === 'L';
            });
            if (!allowChained) {
              return {
                violation: `CVSS Integrity mismatch: ${ev.id} has vector ${ev.cvssVector} (I:N, Integrity: None), refuting claimed code execution or memory/file/firmware modification.`,
                cvssConfirmedClauseTexts,
              };
            }
          }
          if (hasNegatedMatch(clause.text, INTEGRITY_PRED) || hasNegatedMatch(clause.text, INTEGRITY_CORE_PRED)) {
            clauseCvssConfirmed = true;
          }
        } else if (cvss.integrity === 'H' && hasNegatedMatch(clause.text, INTEGRITY_CORE_PRED)) {
          const allowChained = isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.integrity === 'N');
          if (!allowChained) {
            return {
              violation: `CVSS Integrity mismatch: ${ev.id} has vector ${ev.cvssVector} (I:H, High integrity impact), contradicting claimed lack of modification/code-execution impact.`,
              cvssConfirmedClauseTexts,
            };
          }
        }

        // 6. A (Availability) — complete bidirectional
        if (cvss.availability === 'N') {
          if (hasPositiveMatch(clause.text, AVAILABILITY_PRED)) {
            return {
              violation: `CVSS Availability mismatch: ${ev.id} has vector ${ev.cvssVector} (A:N, Availability: None), refuting claimed denial of service/crash.`,
              cvssConfirmedClauseTexts,
            };
          }
          if (hasNegatedMatch(clause.text, AVAILABILITY_PRED) || hasNegatedMatch(clause.text, AVAILABILITY_CORE_PRED)) {
            clauseCvssConfirmed = true;
          }
        } else if (cvss.availability === 'H' && hasNegatedMatch(clause.text, AVAILABILITY_CORE_PRED)) {
          const allowChained = isChainedMultiCve && cveItems.some((o) => parseCvss31Vector(o.cvssVector)?.availability === 'N');
          if (!allowChained) {
            return {
              violation: `CVSS Availability mismatch: ${ev.id} has vector ${ev.cvssVector} (A:H, High availability impact), contradicting claimed lack of availability/DoS impact.`,
              cvssConfirmedClauseTexts,
            };
          }
        }
      }

      if (hasPositiveMatch(clause.text, CONTAINER_ESCAPE_PRED)) {
        const combined = cveItems
          .map((c) => `${c.component ?? ''} ${c.excerpt} ${(c.nvdCpeProducts ?? []).join(' ')}`)
          .join(' ');
        if (!EV_CONTAINER_CONTEXT.test(combined)) {
          return {
            violation: `Mechanism mismatch: cited CVE (${ev.id}) description and CPEs do not involve container runtime isolation or kernel container escape.`,
            cvssConfirmedClauseTexts,
          };
        }
      }
    }

    if (clauseCvssConfirmed && !EXTRA_FABRICATION_JOIN.test(clause.text)) {
      cvssConfirmedClauseTexts.push(clause.text);
    }
  }

  return { violation: null, cvssConfirmedClauseTexts };
}

export function evaluateStructuredCvssAndCpe(
  statement: string,
  evidenceItems: ResolvedEvidenceItem[],
  corpus?: IntelCorpusStore,
): string | null {
  return evaluateStructuredCvssAndCpeDetailed(statement, evidenceItems, corpus).violation;
}
