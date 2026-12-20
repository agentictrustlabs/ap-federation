import { describe, it, expect } from 'vitest';
import site from '../src/index';

// The federation's own services answer under the site's address, as their Workers answer: path, method and body as sent.
describe('/directory and /catalog', () => {
  const seen: Array<{ which: string; method: string; url: string; body: string }> = [];
  const bound = (which: string) => ({ fetch: (async (r: Request) => { seen.push({ which, method: r.method, url: r.url, body: await r.text() }); return new Response(JSON.stringify({ from: which }), { status: 201 }); }) as typeof fetch });
  const env = { PUBLIC_ORIGIN: 'https://fed.example', DIRECTORY: bound('directory'), CATALOG: bound('catalog') };
  it('forwards a listing to the directory, method and body intact', async () => {
    const r = await site.fetch(new Request('https://fed.example/directory/api/towns/river-town', { method: 'PUT', body: '{"listing":1}' }), env);
    expect(r.status).toBe(201);
    expect(seen.at(-1)).toEqual({ which: 'directory', method: 'PUT', url: 'https://internal/api/towns/river-town', body: '{"listing":1}' });
  });
  it('forwards a catalog read, query and all', async () => {
    await site.fetch(new Request('https://fed.example/catalog/context/contexts/agentic-trust/archetypes/person-steward/definition?version=1.0.0'), env);
    expect(seen.at(-1)).toMatchObject({ which: 'catalog', method: 'GET', url: 'https://internal/context/contexts/agentic-trust/archetypes/person-steward/definition?version=1.0.0' });
  });
  it('anything else is still the read-only site', async () => {
    expect((await site.fetch(new Request('https://fed.example/api/health', { method: 'POST' }), env)).status).toBe(405);
    expect((await site.fetch(new Request('https://fed.example/directoryx'), {})).status).not.toBe(503);
  });
});

describe('/.well-known/ap-federation.json', () => {
  it('names the directory, the naming root and the catalog: one URL that bootstraps everything', async () => {
    const r = await site.fetch(new Request('https://fed.example/.well-known/ap-federation.json'), {});
    expect(r.status).toBe(200);
    const j = await r.json() as any;
    expect(j.type).toBe('ap.federation.v1');
    expect(j.directory.names).toBe('https://fed.example/directory/api/names/{name}');
    expect(j.naming.rootChain).toBeTypeOf('number');
    expect(j.naming.records).toContain('atl:cardDigest');
    expect(j.catalog.index).toMatch(/\/catalog\/index\.json$/);
  });
});
