// The standard skills catalog's index — built and checked here, signed by the federation's catalog key.
// EIP-191 personal_sign over canonical JSON (keys sorted), the same rule as a town's descriptor, so one verifier
// reads both.
import { definitionDigest, type AgentHarnessDefinitionV1 } from '@agenticprimitives/capability-claims';

export interface StandardArchetype { context: string; archetype: string; version: string }
export interface CatalogEntry extends StandardArchetype { digest: string; archetypeId?: string }
export interface CatalogDocument { type: 'ap.skills-catalog.v1'; issuedAt: string; entries: CatalogEntry[] }

export function canonical(v: unknown): string {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return '{' + Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

/** One served definition, checked: it hashes to the digest it was served with, and (when given) to the pin. */
export function checkServed(a: StandardArchetype, body: { definition?: AgentHarnessDefinitionV1; digest?: string }, pin?: string): CatalogEntry {
  if (!body.definition || !body.digest) throw new Error(`${a.context}/${a.archetype}: the source served no definition`);
  const digest = definitionDigest(body.definition).toLowerCase();
  if (digest !== body.digest.toLowerCase()) throw new Error(`${a.context}/${a.archetype}: served as ${body.digest} but hashes to ${digest}`);
  if (pin && pin.toLowerCase() !== digest) throw new Error(`${a.context}/${a.archetype}: ${digest} is not the pinned ${pin}`);
  return { ...a, digest, archetypeId: body.definition.archetypeId };
}

export function catalogDocument(entries: CatalogEntry[], issuedAt = new Date().toISOString()): CatalogDocument {
  return { type: 'ap.skills-catalog.v1', issuedAt, entries: [...entries].sort((x, y) => `${x.context}/${x.archetype}`.localeCompare(`${y.context}/${y.archetype}`)) };
}
