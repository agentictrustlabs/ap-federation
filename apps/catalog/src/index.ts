// The federation's standard skills catalog — read-only files, checked on the way out.
//
// It belongs to no town and runs no town's or estate's software. It holds compiled archetype definitions, each
// stored under its own digest, and an index the federation's catalog key signs. It accepts no writes: there is no
// route that changes anything, so there is nothing here for a caller to break into. The worst a compromised bucket
// could do is serve bytes that fail the digest check — here, and again at every Home and runtime that pins them.
import { definitionDigest, type AgentHarnessDefinitionV1 } from '@agenticprimitives/capability-claims';

export interface Env { CATALOG: R2Bucket }

export interface CatalogEntry { context: string; archetype: string; version: string; digest: string; archetypeId?: string }
export interface SignedIndex { catalog: { type: 'ap.skills-catalog.v1'; issuedAt: string; entries: CatalogEntry[] }; signature: string; signer: string }

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, HEAD, OPTIONS' };
const json = (body: unknown, status = 200, cache = 'public, max-age=60'): Response =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, 'content-type': 'application/json; charset=utf-8', 'cache-control': cache } });
const fail = (status: number, error: string) => json({ error }, status, 'no-store');
const DIGEST = /^0x[0-9a-f]{64}$/;
const SEG = /^[a-z0-9][a-z0-9-]{0,63}$/;

async function index(env: Env): Promise<SignedIndex | null> {
  const o = await env.CATALOG.get('index.json');
  return o ? ((await o.json()) as SignedIndex) : null;
}

/** A stored definition, only if its bytes still hash to its digest. */
export async function definitionAt(env: Env, digest: string): Promise<{ definition: AgentHarnessDefinitionV1; digest: string } | { error: string; status: number }> {
  if (!DIGEST.test(digest)) return { error: 'not a digest', status: 400 };
  const o = await env.CATALOG.get(`definitions/${digest}.json`);
  if (!o) return { error: `no definition ${digest}`, status: 404 };
  const body = (await o.json()) as { definition?: AgentHarnessDefinitionV1 };
  if (!body.definition) return { error: 'stored without a definition', status: 502 };
  const actual = definitionDigest(body.definition).toLowerCase();
  if (actual !== digest) return { error: `stored bytes hash to ${actual}, not ${digest}: refused`, status: 502 };
  return { definition: body.definition, digest };
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    if (req.method !== 'GET' && req.method !== 'HEAD') return fail(405, 'this catalog is read-only');
    const p = new URL(req.url).pathname.replace(/\/+$/, '') || '/';

    if (p === '/') return json({ service: 'ap-federation standard skills catalog', index: '/index.json', definition: '/definitions/<digest>.json', registry: '/context/contexts/<context>/archetypes/<id>/definition' });
    if (p === '/index.json') {
      const i = await index(env);
      return i ? json(i) : fail(404, 'no catalog published yet');
    }
    let m = p.match(/^\/definitions\/(0x[0-9a-f]{64})\.json$/);
    if (m) {
      const r = await definitionAt(env, m[1]!);
      // Immutable: a digest names one set of bytes forever.
      return 'error' in r ? fail(r.status, r.error) : json(r, 200, 'public, max-age=31536000, immutable');
    }
    m = p.match(/^\/context\/contexts\/([^/]+)\/archetypes(?:\/([^/]+)\/definition)?$/);
    if (m) {
      const [context, archetype] = [m[1]!, m[2]];
      if (!SEG.test(context) || (archetype !== undefined && !SEG.test(archetype))) return fail(400, 'not a context or archetype id');
      const i = await index(env);
      if (!i) return fail(404, 'no catalog published yet');
      const inContext = i.catalog.entries.filter((e) => e.context === context);
      if (archetype === undefined) return json({ context, archetypes: inContext.map((e) => ({ id: e.archetype, version: e.version, digest: e.digest, archetypeId: e.archetypeId })) });
      const entry = inContext.find((e) => e.archetype === archetype);
      if (!entry) return fail(404, `no archetype "${archetype}" in ${context}`);
      const r = await definitionAt(env, entry.digest);
      return 'error' in r ? fail(r.status, r.error) : json({ ...r, version: entry.version, catalog: { signer: i.signer, issuedAt: i.catalog.issuedAt } });
    }
    return fail(404, 'not found');
  },
};
