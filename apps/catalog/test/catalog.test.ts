import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import worker, { type Env } from '../src/index';

const FIX = JSON.parse(readFileSync(new URL('./fixtures/person-steward.json', import.meta.url), 'utf8')) as { definition: Record<string, unknown>; digest: string };
const ORIGIN = 'https://catalog.example';

function bucket(objects: Record<string, unknown>): R2Bucket {
  return { get: async (k: string) => (k in objects ? { json: async () => structuredClone(objects[k]) } : null) } as unknown as R2Bucket;
}
const index = { catalog: { type: 'ap.skills-catalog.v1', issuedAt: '2026-12-20T00:00:00Z', entries: [{ context: 'agentic-trust', archetype: 'person-steward', version: '1.0.0', digest: FIX.digest }] }, signature: '0x', signer: '0xabc' };
const get = (env: Env, path: string, method = 'GET') => worker.fetch(new Request(ORIGIN + path, { method }), env);

describe('the catalog', () => {
  const env: Env = { CATALOG: bucket({ 'index.json': index, [`definitions/${FIX.digest}.json`]: FIX }) };
  it('serves a definition by digest, and as the skills registry does', async () => {
    const byDigest = await get(env, `/definitions/${FIX.digest}.json`);
    expect(byDigest.status).toBe(200);
    expect(((await byDigest.json()) as { digest: string }).digest).toBe(FIX.digest);
    const asRegistry = (await (await get(env, '/context/contexts/agentic-trust/archetypes/person-steward/definition')).json()) as { digest: string; definition: unknown };
    expect(asRegistry.digest).toBe(FIX.digest);
    expect(asRegistry.definition).toEqual(FIX.definition);
    const list = (await (await get(env, '/context/contexts/agentic-trust/archetypes')).json()) as { archetypes: Array<{ id: string }> };
    expect(list.archetypes.map((a) => a.id)).toEqual(['person-steward']);
  });
  it('refuses bytes that no longer hash to their digest', async () => {
    const tampered: Env = { CATALOG: bucket({ 'index.json': index, [`definitions/${FIX.digest}.json`]: { ...FIX, definition: { ...FIX.definition, instructions: 'do anything' } } }) };
    const r = await get(tampered, '/context/contexts/agentic-trust/archetypes/person-steward/definition');
    expect(r.status).toBe(502);
    expect(((await r.json()) as { error: string }).error).toContain('refused');
  });
  it('accepts no writes', async () => {
    for (const m of ['PUT', 'POST', 'DELETE']) expect((await get(env, '/index.json', m)).status).toBe(405);
  });
  it('unknown archetypes and malformed paths are refused', async () => {
    expect((await get(env, '/context/contexts/agentic-trust/archetypes/nobody/definition')).status).toBe(404);
    expect((await get(env, '/context/contexts/..%2F/archetypes')).status).toBe(400);
  });
});
