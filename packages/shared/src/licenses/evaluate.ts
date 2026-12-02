/**
 * The licence policy and its evaluator: classifies the licences of one dependency (an AND of the
 * entries, each an SPDX expression after normalisation) as allowed, forbidden or unknown.
 */
import { z } from 'zod';
import { compareCodeUnits } from '../rules/dedupe';
import { licenseTerms, parseLicenseExpression, type LicenseExpr } from './expression';
import { groupOf, type LicenseGroupId } from './groups';
import { normalizeLicense } from './normalize';
import { canonicalTerm, COMMONS_CLAUSE, isSpdxException, isSpdxId, splitTerm } from './spdx';

export interface LicensePolicy {
  mode: 'denylist' | 'allowlist';
  forbiddenGroups: LicenseGroupId[];
  forbidden: string[]; // canonical ids or "id WITH exception"
  allowed: string[];
  warnUnknown: boolean;
}

export const EMPTY_LICENSE_POLICY: LicensePolicy = {
  mode: 'denylist',
  forbiddenGroups: [],
  forbidden: [],
  allowed: [],
  warnUnknown: false,
};

export type LicenseVerdict = 'allowed' | 'forbidden' | 'unknown';
export interface Classification {
  verdict: LicenseVerdict;
  culprits: string[];
  group: LicenseGroupId | null;
}

/** A term is recognised when its id is on the SPDX list or it belongs to a licence group. */
function isRecognised(term: string): boolean {
  const base = splitTerm(term).id;
  return isSpdxId(base) || groupOf(term) !== null;
}

interface Node {
  forbidden: boolean;
  allUnrecognised: boolean;
  culprits: string[];
}

function evaluateExpr(expr: LicenseExpr, forbidsLeaf: (term: string) => boolean): Node {
  if (expr.kind === 'id' || expr.kind === 'with') {
    const term = licenseTerms(expr)[0] ?? '';
    const forbidden = forbidsLeaf(term);
    return {
      forbidden,
      allUnrecognised: !isRecognised(term),
      culprits: forbidden ? [term] : [],
    };
  }
  const left = evaluateExpr(expr.left, forbidsLeaf);
  const right = evaluateExpr(expr.right, forbidsLeaf);
  const forbidden =
    expr.kind === 'and' ? left.forbidden || right.forbidden : left.forbidden && right.forbidden;
  return {
    forbidden,
    allUnrecognised: left.allUnrecognised && right.allUnrecognised,
    culprits: forbidden ? [...left.culprits, ...right.culprits] : [],
  };
}

export function classify(licenses: readonly string[], policy: LicensePolicy): Classification {
  return licenseClassifier(policy)(licenses);
}

/**
 * `classify` with the policy prepared once (its lists canonicalised into sets), for judging many
 * dependencies by one policy. Later changes to `policy` do not reach the returned function.
 */
export function licenseClassifier(
  policy: LicensePolicy,
): (licenses: readonly string[]) => Classification {
  const mode = policy.mode;
  const allowed = new Set(policy.allowed.map(canonicalTerm));
  const forbiddenTerms = new Set(policy.forbidden.map(canonicalTerm));
  const groups = new Set<LicenseGroupId>(policy.forbiddenGroups);

  const forbidsLeaf =
    mode === 'allowlist'
      ? (term: string): boolean => {
          const base = splitTerm(term).id;
          return !(allowed.has(term) || allowed.has(base));
        }
      : (term: string): boolean => {
          // The exact rule on the whole term first, then the rule of its id, then the groups.
          const base = splitTerm(term).id;
          if (allowed.has(term)) return false;
          if (forbiddenTerms.has(term)) return true;
          if (base !== term) {
            if (allowed.has(base)) return false;
            if (forbiddenTerms.has(base)) return true;
          }
          const group = groupOf(term);
          return group !== null && groups.has(group);
        };

  return (licenses) => judge(licenses, mode, forbidsLeaf);
}

/** What `judge` gathers over a dependency's licence entries. */
interface Judgement {
  forbidden: boolean;
  allUnrecognised: boolean;
  parsed: number;
  culprits: Set<string>;
  /** Culprits that are text, not an expression: they belong to no group. */
  rawCulprits: Set<string>;
}

function judge(
  licenses: readonly string[],
  mode: LicensePolicy['mode'],
  forbidsLeaf: (term: string) => boolean,
): Classification {
  const j: Judgement = {
    forbidden: false,
    allUnrecognised: true,
    parsed: 0,
    culprits: new Set<string>(),
    rawCulprits: new Set<string>(),
  };
  for (const entry of licenses) judgeEntry(entry, mode, forbidsLeaf, j);

  const { forbidden, allUnrecognised, parsed, culprits, rawCulprits } = j;
  if (parsed === 0) return { verdict: 'unknown', culprits: [], group: null };
  if (forbidden) {
    const sorted = [...culprits].sort(compareCodeUnits);
    const first = sorted[0];
    return {
      verdict: 'forbidden',
      culprits: sorted,
      group: first === undefined || rawCulprits.has(first) ? null : groupOf(first),
    };
  }
  return { verdict: allUnrecognised ? 'unknown' : 'allowed', culprits: [], group: null };
}

/** One licence entry of a dependency judged into `j`. */
function judgeEntry(
  entry: string,
  mode: LicensePolicy['mode'],
  forbidsLeaf: (term: string) => boolean,
  j: Judgement,
): void {
  const text = normalizeLicense(entry);
  if (text === '') return; // an empty entry names nothing
  j.parsed++;
  const expr = parseLicenseExpression(text);
  let node: Node;
  if (expr === null) {
    // Text that is not an expression is one unrecognised term and is never taken apart: no rule
    // or group applies to it, so a denylist lets it through and an allowlist refuses it.
    const refused = mode === 'allowlist';
    node = { forbidden: refused, allUnrecognised: true, culprits: refused ? [text] : [] };
    if (refused) j.rawCulprits.add(text);
  } else node = evaluateExpr(expr, forbidsLeaf);
  if (node.forbidden) j.forbidden = true;
  if (!node.allUnrecognised) j.allUnrecognised = false;
  for (const c of node.culprits) j.culprits.add(c);
}

const GROUP_IDS = [
  'network-copyleft',
  'strong-copyleft',
  'weak-copyleft',
  'non-commercial-or-source-available',
] as const satisfies readonly LicenseGroupId[];

const policyList = z.array(z.string().trim().min(1).max(256)).max(500);

export const licensePolicySchema: z.ZodType<LicensePolicy> = z.object({
  mode: z.enum(['denylist', 'allowlist']),
  forbiddenGroups: z.array(z.enum(GROUP_IDS)).max(GROUP_IDS.length),
  forbidden: policyList,
  allowed: policyList,
  warnUnknown: z.boolean(),
});

function isKnownTerm(entry: string): boolean {
  const term = canonicalTerm(entry);
  const { id, exception } = splitTerm(term);
  if (exception === null) return isSpdxId(id) || groupOf(term) !== null;
  return isSpdxId(id) && (isSpdxException(exception) || exception === COMMONS_CLAUSE);
}

/** The entries of the policy's `forbidden` and `allowed` lists that are not SPDX ids or terms. */
export function invalidLicenseIds(policy: LicensePolicy): string[] {
  return [...policy.forbidden, ...policy.allowed].filter((e) => !isKnownTerm(e));
}
