// The federation's TOWN DIRECTORY (https://federation.agenticprimitives.foundation/directory, through the site's binding).
//
// A town lists itself with its own key and every federation service finds it from then on, with no redeploy of the
// site, the catalog, or any town's or estate's code. The directory belongs to no town: it runs no town's software,
// knows no estate's accounts, and decides nothing about estates. It records what a town signed and what that town's
// descriptor says, and answers it back.
//
// WHO MAY WRITE A ROW: only the key that signs the town's descriptor, in a fresh listing naming this directory. A
// town id belongs to the first key that lists it; a later listing under another key is refused (a town that moves its
// key re-signs its descriptor with the old key's say-so elsewhere, then is relisted by an operator — not here). The
// register's towns (federation.yaml) are the register's and cannot be listed here at all.
//
// WHO MAY REMOVE A ROW: the same key, in a fresh signed `{ delist: id, at }` (DELETE /api/towns/:id), once — a signed
// delisting is not accepted twice. The row goes, and so does the name the listing took.
import federationYaml from '../../../federation.yaml';
import { parseFederation } from '../../site/src/federation';
import { fresh, signedBy } from './signed';
import { holdName, mayListTown, nameStatus, releaseTown, takeEstate, takeTown } from './names';

export interface Env {
  TOWNS: KVNamespace;
  /** The federation's naming root (AP Commons): its public gateway, registry and the .town / .estate root nodes. */
  NAMING_RPC?: string; NAMING_REGISTRY?: string; TOWN_ROOT_NODE?: string; ESTATE_ROOT_NODE?: string;
  PUBLIC_ORIGIN?: string;
  /** Earlier addresses of this directory, comma-separated: a listing signed for one of them is accepted too. */
  ALSO_ORIGINS?: string;
  MIN_GENERATION?: string;
}

export interface DirectoryTown {
  id: string;
  name: string;
  chainId: number;
  generation: number;
  descriptor: string;
  signer: string;
  services: { agent?: string; naming?: string; registry?: string; estates?: string; createEstate?: string };
  /** Who may start an estate in this town, as its signed descriptor says: anyone (`open`) or only with an operator's approval (`approval`, when it says nothing). */
  estates?: { admission: 'open' | 'approval'; perDay: number };
  names: { roots: string[]; estateRoot: string };
  keyCustody: unknown;
  listedAt: string;
  updatedAt: string;
}

const ID_RE = /^[a-z][a-z0-9-]{1,39}$/;
const HTTPS = /^https:\/\/[^\s]+$/;
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, PUT, POST, DELETE, OPTIONS', 'access-control-allow-headers': 'content-type' };
const json = (body: unknown, status = 200, maxAge = 0): Response =>
  new Response(JSON.stringify(body, null, 2), { status, headers: { ...CORS, 'content-type': 'application/json; charset=utf-8', 'cache-control': maxAge ? `public, max-age=${maxAge}` : 'no-store' } });
const fail = (status: number, error: string) => json({ ok: false, error }, status);

const mine = (env: Env, origin: string): string[] => [origin, ...String(env.ALSO_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean)];

let registerCache: ReturnType<typeof parseFederation> | null = null;
const register = () => (registerCache ??= parseFederation(federationYaml));

type Fetch = typeof fetch;
const getJson = async (f: Fetch, url: string, ms = 15_000): Promise<any> => {
  const r = await f(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(ms) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.json();
};

/** A listing, checked: the town's own key, fresh, for this directory, and its descriptor fetched and checked too. */
export async function townFromListing(env: Env, id: string, body: any, origin: string, f: Fetch = fetch, now = Date.now()): Promise<{ town: Omit<DirectoryTown, 'listedAt' | 'updatedAt'> } | { error: string; status?: number }> {
  const { listing, signature, signer } = body ?? {};
  if (!ID_RE.test(id)) return { error: 'not a town id' };
  if (register().towns.some((t) => t.id === id)) return { error: `"${id}" is a town of the federation's register`, status: 409 };
  if (listing?.type !== 'ap.town-listing.v1' || listing.town !== id) return { error: `not a listing for "${id}"` };
  if (!mine(env, origin).includes(listing.site)) return { error: `the listing is for ${listing.site}, not this directory (${origin})` };
  if (!fresh(listing.at, now)) return { error: 'the listing is stale: sign it again' };
  if (!signedBy(listing, signature, signer)) return { error: `the listing is not signed by ${signer}` };
  if (!HTTPS.test(String(listing.descriptor))) return { error: 'descriptor: an https URL' };
  let signed: any;
  try { signed = await getJson(f, listing.descriptor, 20_000); } catch (e) { return { error: `the descriptor did not answer (${e instanceof Error ? e.message : String(e)})` }; }
  const d = signed?.descriptor;
  if (d?.type !== 'ap.town-descriptor.v1') return { error: 'not a town descriptor' };
  if (!signedBy(d, signed.signature, signed.signer)) return { error: "the descriptor's signature does not verify" };
  if (String(signed.signer).toLowerCase() !== String(signer).toLowerCase()) return { error: `the descriptor is signed by ${signed.signer}, the listing by ${signer}` };
  if (d.town !== id) return { error: `the descriptor is for "${d.town}", not "${id}"` };
  const min = Number(env.MIN_GENERATION ?? 5);
  if (!(Number(d.chain?.generation) >= min)) return { error: `the town's contracts are generation ${d.chain?.generation ?? 'unknown'}; the federation lists generation ${min} and later` };
  if (!Number.isInteger(d.chain?.id)) return { error: 'the descriptor names no chain id' };
  const services = d.services ?? {};
  for (const k of ['agent', 'naming', 'registry', 'estates', 'createEstate']) if (services[k] !== undefined && !HTTPS.test(String(services[k]))) return { error: `services.${k}: an https URL` };
  if (!services.estates) return { error: 'the descriptor names no estate registry (services.estates)' };
  // Unsaid (a descriptor from before the rule): its operators decide. AP Studio writes `open` into every new town's descriptor.
  const admission = d.estates?.admission ?? 'approval';
  if (admission !== 'open' && admission !== 'approval') return { error: 'estates.admission: open or approval' };
  // How many estates the town's build starts in a day; five unless it says.
  const perDay = d.estates?.perDay ?? 5;
  if (!Number.isInteger(perDay) || perDay < 0 || perDay > 1000) return { error: 'estates.perDay: a whole number, 0–1000' };
  return {
    town: {
      id, name: String(d.name ?? id).slice(0, 80), chainId: d.chain.id, generation: Number(d.chain.generation), descriptor: listing.descriptor,
      signer: String(signed.signer).toLowerCase(),
      services: { agent: services.agent, naming: services.naming, registry: services.registry, estates: services.estates, ...(services.createEstate ? { createEstate: services.createEstate } : {}) },
      estates: { admission, perDay },
      names: { roots: Array.isArray(d.names?.roots) ? d.names.roots.map(String).slice(0, 50) : [], estateRoot: String(d.names?.estateRoot ?? 'estate') },
      keyCustody: d.keyCustody ?? null,
    },
  };
}

/** How long a used delisting signature is remembered: past the freshness window either way of now. */
const DELIST_SEEN_SECONDS = 25 * 60;

/**
 * A town delists itself: `{ statement: { delist: id, at }, signature, signer }`, signed (EIP-191 over canonical JSON,
 * as a listing is) by the key that listed it, fresh, and not seen before. The row goes, and the name its listing took.
 */
export async function delistTown(env: Env, id: string, body: any, now = Date.now()): Promise<{ status: number; body: unknown }> {
  const { statement, signature, signer } = body ?? {};
  if (!ID_RE.test(id)) return { status: 400, body: { ok: false, error: 'not a town id' } };
  if (!statement || typeof statement !== 'object' || statement.delist !== id) return { status: 400, body: { ok: false, error: `not a delisting of "${id}"` } };
  if (!fresh(statement.at, now)) return { status: 400, body: { ok: false, error: 'the delisting is stale: sign it again' } };
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(signer)) || !signedBy(statement, signature, signer)) return { status: 401, body: { ok: false, error: `the delisting is not signed by ${signer}` } };
  const was = await env.TOWNS.get<DirectoryTown>('town:' + id, 'json');
  if (!was) return { status: 404, body: { ok: false, error: `no town "${id}" in the directory` } };
  if (String(was.signer).toLowerCase() !== String(signer).toLowerCase()) return { status: 403, body: { ok: false, error: `"${id}" is listed by ${was.signer}; ${signer} cannot delist it` } };
  const seen = 'seen:delist:' + String(signature).toLowerCase();
  if (await env.TOWNS.get(seen)) return { status: 409, body: { ok: false, error: 'this delisting was already used: sign a new one' } };
  await env.TOWNS.put(seen, id, { expiration: Math.ceil(now / 1000) + DELIST_SEEN_SECONDS });
  await env.TOWNS.delete('town:' + id);
  const released = await releaseTown(env, id, was.signer);
  return { status: 200, body: { ok: true, delisted: id, nameReleased: released } };
}

export async function listTowns(env: Env): Promise<DirectoryTown[]> {
  const out: DirectoryTown[] = [];
  let cursor: string | undefined;
  do {
    const page = await env.TOWNS.list({ prefix: 'town:', cursor });
    const rows = await Promise.all(page.keys.map((k) => env.TOWNS.get<DirectoryTown>(k.name, 'json')));
    for (const r of rows) if (r) out.push(r);
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return out.sort((a, b) => a.id.localeCompare(b.id));
}

const originOf = (u: unknown): string | null => {
  try { const x = new URL(String(u)); return x.protocol === 'https:' ? x.origin : null; } catch { return null; }
};

/** Each town's own estate list: the directory's towns from their registries, the register's from their agents. */
export async function townEstates(env: Env, f: Fetch = fetch): Promise<Array<{ town: string; ok: boolean; estates: any[]; error?: string }>> {
  const sources: Array<{ town: string; url: string }> = [
    ...(await listTowns(env)).map((t) => ({ town: t.id, url: t.services.estates! })),
    ...register().towns.filter((t) => t.agent && t.status !== 'retired').map((t) => ({ town: t.id, url: `${t.agent}/api/town` })),
  ];
  return Promise.all(sources.map(async (s) => {
    try {
      const b = await getJson(f, s.url, 10_000);
      return { town: s.town, ok: true, estates: Array.isArray(b?.estates) ? b.estates.slice(0, 1000) : [] };
    } catch (e) { return { town: s.town, ok: false, estates: [], error: e instanceof Error ? e.message : String(e) }; }
  }));
}

/** Every estate Home a town names. A stopped estate's Home is not one a shared service should answer: its town turned it off. */
export async function estateHomes(env: Env, f: Fetch = fetch): Promise<{ homes: string[]; towns: Array<{ town: string; ok: boolean; estates: number; error?: string }> }> {
  const all = await townEstates(env, f);
  const homes = new Set<string>();
  for (const t of all) for (const e of t.estates) { if (e?.status === 'stopped') continue; const o = originOf(e?.home); if (o) homes.add(o); }
  return { homes: [...homes].sort(), towns: all.map((t) => ({ town: t.town, ok: t.ok, estates: t.estates.length, ...(t.error ? { error: t.error } : {}) })) };
}

/** Every estate a town lists is built: take its name. Run hourly, and when asked for one name. */
export async function sweepEstateNames(env: Env, f: Fetch = fetch, only?: string): Promise<Array<{ name: string; town: string; result: string }>> {
  const out: Array<{ name: string; town: string; result: string }> = [];
  for (const t of await townEstates(env, f)) {
    for (const e of t.estates) {
      const id = String(e?.id ?? '');
      if (!id || (only && id !== only)) continue;
      out.push({ name: id, town: t.town, result: await takeEstate(env, register(), id, t.town) });
    }
  }
  return out;
}

export default {
  async scheduled(_c: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(sweepEstateNames(env).then(() => undefined));
  },
  async fetch(req: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    const p = url.pathname.replace(/\/+$/, '') || '/';
    const origin = env.PUBLIC_ORIGIN ?? url.origin;

    if (p === '/' && req.method === 'GET') {
      return json({
        service: 'ap-federation town directory', list: 'PUT /api/towns/:id {listing, signature, signer} — ap-studio town join --site ' + origin, delist: 'DELETE /api/towns/:id {statement: {delist, at}, signature, signer}', towns: 'GET /api/towns', homes: 'GET /api/homes',
        names: 'GET /api/names/:name (free | held | taken) · PUT /api/names/:name {hold, signature, signer}: hold a free name for 14 days · POST /api/names/:name/take: an estate its town now lists',
      }, 200, 60);
    }
    if (p === '/api/towns' && req.method === 'GET') {
      const listed = await listTowns(env);
      const reg = register().towns.map((t) => ({ id: t.id, chainId: t.chainId, status: t.status, agent: t.agent ?? null, naming: t.naming ?? null, source: 'register' as const }));
      return json({ towns: [...listed.map((t) => ({ ...t, source: 'directory' as const })), ...reg] }, 200, 30);
    }
    // THE OVERALL VIEW (Studio): every town — the directory's and the register's — with its rule and its estates as it
    // lists them. Public facts only; cached a minute.
    if (p === '/api/overview' && req.method === 'GET') {
      const cache = (globalThis as any).caches?.default as Cache | undefined;
      const key = new Request(origin + '/api/overview');
      const hit = cache ? await cache.match(key).catch(() => undefined) : undefined;
      if (hit) return hit;
      const listed = await listTowns(env);
      const estates = new Map((await townEstates(env)).map((t) => [t.town, t]));
      const pick = (e: any) => ({ id: String(e?.id ?? ''), ...(e?.name ? { name: String(e.name).slice(0, 80) } : {}), ...(originOf(e?.home) ? { home: originOf(e.home) } : {}), status: e?.status === 'stopped' ? 'stopped' : 'running' });
      const towns = [
        ...listed.map((t) => ({ id: t.id, name: t.name, chainId: t.chainId, generation: t.generation, source: 'directory', site: t.services.agent ?? null, descriptor: t.descriptor, rule: t.estates ?? { admission: 'approval', perDay: 5 }, createEstate: t.services.createEstate ?? null, answered: estates.get(t.id)?.ok ?? false, estates: (estates.get(t.id)?.estates ?? []).map(pick).filter((e) => e.id) })),
        ...register().towns.filter((t) => t.status !== 'retired' && !listed.some((l) => l.id === t.id)).map((t) => ({ id: t.id, name: t.id, chainId: t.chainId, generation: null, source: 'register', site: t.portal ?? t.agent ?? null, descriptor: null, rule: null, createEstate: null, answered: estates.get(t.id)?.ok ?? false, estates: (estates.get(t.id)?.estates ?? []).map(pick).filter((e) => e.id) })),
      ];
      const res = json({ towns, at: new Date().toISOString() }, 200, 60);
      if (cache) ctx?.waitUntil(cache.put(key, res.clone()).catch(() => {}));
      return res;
    }
    if (p === '/api/homes' && req.method === 'GET') {
      const cache = (globalThis as any).caches?.default as Cache | undefined;
      const key = new Request(origin + '/api/homes');
      const hit = cache ? await cache.match(key).catch(() => undefined) : undefined;
      if (hit) return hit;
      const res = json(await estateHomes(env), 200, 300);
      if (cache) ctx?.waitUntil(cache.put(key, res.clone()).catch(() => {}));
      return res;
    }
    // ── names: one namespace for towns and estates ──
    const nm = p.match(/^\/api\/names\/([^/]+)(\/take)?$/);
    if (nm) {
      const name = decodeURIComponent(nm[1]!).toLowerCase();
      if (!nm[2] && req.method === 'GET') return json(await nameStatus(env, register(), name), 200, 0);
      if (!nm[2] && req.method === 'PUT') {
        const r = await holdName(env, register(), name, await req.json().catch(() => null), mine(env, origin), Date.now(), req.headers.get('cf-connecting-ip') ?? '');
        return json(r.body, r.status);
      }
      // An estate's build is done when its town lists it: anyone may ask for its name to be taken now, not at the hour.
      if (nm[2] && req.method === 'POST') {
        const done = await sweepEstateNames(env, fetch, name);
        const s = await nameStatus(env, register(), name);
        return json({ ...s, found: done }, done.some((d) => d.result === 'taken' || d.result === 'already') ? 200 : 404);
      }
      return fail(405, 'GET or PUT, or POST …/take');
    }

    const m = p.match(/^\/api\/towns\/([^/]+)$/);
    if (m) {
      const id = decodeURIComponent(m[1]!);
      if (req.method === 'GET') {
        const t = ID_RE.test(id) ? await env.TOWNS.get<DirectoryTown>('town:' + id, 'json') : null;
        return t ? json({ ...t, source: 'directory' }, 200, 30) : fail(404, `no town "${id}" in the directory`);
      }
      if (req.method === 'PUT') {
        const body = await req.json().catch(() => null);
        const r = await townFromListing(env, id, body, origin);
        if ('error' in r) return fail(r.status ?? 400, r.error);
        const was = await env.TOWNS.get<DirectoryTown>('town:' + id, 'json');
        if (was && was.signer !== r.town.signer) return fail(409, `"${id}" is listed by ${was.signer}; a listing by ${r.town.signer} cannot replace it`);
        if (!was) { const why = await mayListTown(env, register(), id, r.town.signer); if (why) return fail(409, why); }
        const now = new Date().toISOString();
        const row: DirectoryTown = { ...r.town, listedAt: was?.listedAt ?? now, updatedAt: now };
        await env.TOWNS.put('town:' + id, JSON.stringify(row));
        await takeTown(env, id, r.town.signer);
        return json({ ok: true, town: { ...row, source: 'directory' } }, was ? 200 : 201);
      }
      if (req.method === 'DELETE') {
        const r = await delistTown(env, id, await req.json().catch(() => null));
        return json(r.body, r.status);
      }
      return fail(405, 'GET, PUT or DELETE');
    }
    return fail(404, 'not found');
  },
};
