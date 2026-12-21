import { describe, it, expect, beforeEach } from 'vitest';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import worker, { townFromListing, estateHomes, delistTown, type Env } from '../src/index';
import { nameStatus } from '../src/names';
import { canonical } from '../src/signed';

const ORIGIN = 'https://directory.example';
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

function key() {
  const priv = secp256k1.utils.randomPrivateKey();
  const address = '0x' + hex(keccak_256(secp256k1.getPublicKey(priv, false).slice(1)).slice(-20));
  const sign = (value: unknown) => {
    const msg = new TextEncoder().encode(canonical(value));
    const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${msg.length}`);
    const all = new Uint8Array(prefix.length + msg.length); all.set(prefix); all.set(msg, prefix.length);
    const s = secp256k1.sign(keccak_256(all), priv);
    return '0x' + hex(s.toCompactRawBytes()) + (27 + s.recovery).toString(16);
  };
  return { address, sign };
}

function kv(): KVNamespace {
  const m = new Map<string, string>();
  return {
    get: async (k: string, t?: string) => { const v = m.get(k); return v == null ? null : t === 'json' ? JSON.parse(v) : v; },
    put: async (k: string, v: string) => { m.set(k, v); },
    delete: async (k: string) => { m.delete(k); },
    list: async ({ prefix = '' } = {}) => ({ keys: [...m.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true }),
  } as unknown as KVNamespace;
}

const DESC_URL = 'https://town.example/.well-known/ap-town.json';
function descriptorFor(k: ReturnType<typeof key>, over: Record<string, unknown> = {}) {
  const descriptor = {
    type: 'ap.town-descriptor.v1', town: 'river-town', name: 'River Town', issuedAt: new Date().toISOString(),
    chain: { id: 777, generation: 5 },
    services: { agent: 'https://agent.example', naming: 'https://naming.example', estates: 'https://agent.example/api/registry' },
    names: { roots: ['me', 'org'], estateRoot: 'estate' }, ...over,
  };
  return { descriptor, signature: k.sign(descriptor), signer: k.address };
}
function listingBy(k: ReturnType<typeof key>, over: Record<string, unknown> = {}) {
  const listing = { type: 'ap.town-listing.v1', town: 'river-town', descriptor: DESC_URL, site: ORIGIN, at: new Date().toISOString(), ...over };
  return { listing, signature: k.sign(listing), signer: k.address };
}
const serving = (routes: Record<string, unknown>) => (async (u: string) => {
  const body = routes[String(u)];
  return body === undefined ? new Response('no', { status: 404 }) : new Response(JSON.stringify(body));
}) as unknown as typeof fetch;

let env: Env;
beforeEach(() => { env = { TOWNS: kv(), PUBLIC_ORIGIN: ORIGIN, MIN_GENERATION: '5' }; });

describe('a town lists itself with its own key', () => {
  it('a good listing gives the town as its descriptor says', async () => {
    const k = key();
    const r = await townFromListing(env, 'river-town', listingBy(k), ORIGIN, serving({ [DESC_URL]: descriptorFor(k) }));
    expect('town' in r && r.town).toMatchObject({ id: 'river-town', name: 'River Town', chainId: 777, generation: 5, signer: k.address, services: { estates: 'https://agent.example/api/registry' } });
  });
  it("the town's estate rule as its descriptor says; unsaid, its operators decide, five a day", async () => {
    const k = key();
    const d = await townFromListing(env, 'river-town', listingBy(k), ORIGIN, serving({ [DESC_URL]: descriptorFor(k) }));
    expect('town' in d && d.town.estates).toEqual({ admission: 'approval', perDay: 5 });
    const o = await townFromListing(env, 'river-town', listingBy(k), ORIGIN, serving({ [DESC_URL]: descriptorFor(k, { estates: { admission: 'open' } }) }));
    expect('town' in o && o.town.estates).toEqual({ admission: 'open', perDay: 5 });
    const s = await townFromListing(env, 'river-town', listingBy(k), ORIGIN, serving({ [DESC_URL]: descriptorFor(k, { estates: { admission: 'approval', perDay: 2 } }) }));
    expect('town' in s && s.town.estates).toEqual({ admission: 'approval', perDay: 2 });
    const bad = await townFromListing(env, 'river-town', listingBy(k), ORIGIN, serving({ [DESC_URL]: descriptorFor(k, { estates: { admission: 'anyone' } }) }));
    expect('error' in bad && bad.error).toMatch(/admission/);
  });
  it.each<[string, (k: ReturnType<typeof key>, o: ReturnType<typeof key>) => { body: unknown; desc: unknown }, string]>([
    ['another key signed the listing', (k, o) => ({ body: { ...listingBy(o), signer: k.address }, desc: descriptorFor(k) }), 'not signed by'],
    ['the descriptor is signed by another key', (k, o) => ({ body: listingBy(k), desc: descriptorFor(o) }), 'the descriptor is signed by'],
    ['the descriptor was altered', (k) => ({ body: listingBy(k), desc: { ...descriptorFor(k), descriptor: { ...descriptorFor(k).descriptor, name: 'Evil' } } }), 'does not verify'],
    ['a stale listing', (k) => ({ body: listingBy(k, { at: new Date(Date.now() - 3600_000).toISOString() }) , desc: descriptorFor(k) }), 'stale'],
    ['a listing for another directory', (k) => ({ body: listingBy(k, { site: 'https://elsewhere.example' }), desc: descriptorFor(k) }), 'not this directory'],
    ['older contracts', (k) => ({ body: listingBy(k), desc: descriptorFor(k, { chain: { id: 777, generation: 4 } }) }), 'generation 4'],
    ['no estate registry', (k) => ({ body: listingBy(k), desc: descriptorFor(k, { services: { naming: 'https://naming.example' } }) }), 'no estate registry'],
  ])('refused: %s', async (_, make, error) => {
    const k = key(); const o = key();
    const { body, desc } = make(k, o);
    const r = await townFromListing(env, 'river-town', body, ORIGIN, serving({ [DESC_URL]: desc }));
    expect('error' in r && r.error).toContain(error);
  });
  it("a listing for one of the directory's earlier addresses is accepted", async () => {
    const k = key();
    const r = await townFromListing({ ...env, ALSO_ORIGINS: 'https://old.example/directory' }, 'river-town', listingBy(k, { site: 'https://old.example/directory' }), ORIGIN, serving({ [DESC_URL]: descriptorFor(k) }));
    expect('town' in r).toBe(true);
  });
  it("a register town's id cannot be listed", async () => {
    const k = key();
    const r = await townFromListing(env, 'faithchain', listingBy(k, { town: 'faithchain' }), ORIGIN, serving({}));
    expect('error' in r && r.error).toContain('register');
  });
});

describe('the directory over HTTP', () => {
  const put = (id: string, body: unknown) => worker.fetch(new Request(`${ORIGIN}/api/towns/${id}`, { method: 'PUT', body: JSON.stringify(body) }), env);
  it('lists, answers, and keeps a town to the key that first listed it', async () => {
    const k = key(); const thief = key();
    const real = globalThis.fetch;
    globalThis.fetch = serving({ [DESC_URL]: descriptorFor(k) });
    try {
      expect((await put('river-town', listingBy(k))).status).toBe(201);
      expect((await put('river-town', listingBy(k))).status).toBe(200);
      globalThis.fetch = serving({ [DESC_URL]: descriptorFor(thief) });
      const stolen = await put('river-town', listingBy(thief));
      expect(stolen.status).toBe(409);
    } finally { globalThis.fetch = real; }
    const towns = (await (await worker.fetch(new Request(`${ORIGIN}/api/towns`), env)).json()) as { towns: Array<{ id: string; source: string; signer?: string }> };
    expect(towns.towns.find((t) => t.id === 'river-town')).toMatchObject({ source: 'directory', signer: k.address });
    expect(towns.towns.some((t) => t.source === 'register')).toBe(true);
  });
});

describe('a town delists itself with the key that listed it', () => {
  const put = (id: string, body: unknown) => worker.fetch(new Request(`${ORIGIN}/api/towns/${id}`, { method: 'PUT', body: JSON.stringify(body) }), env);
  const del = (id: string, body: unknown) => worker.fetch(new Request(`${ORIGIN}/api/towns/${id}`, { method: 'DELETE', body: JSON.stringify(body) }), env);
  const delisting = (k: ReturnType<typeof key>, over: Record<string, unknown> = {}) => {
    const statement = { delist: 'river-town', at: new Date().toISOString(), ...over };
    return { statement, signature: k.sign(statement), signer: k.address };
  };
  const listed = async (k: ReturnType<typeof key>) => {
    const real = globalThis.fetch;
    globalThis.fetch = serving({ [DESC_URL]: descriptorFor(k) });
    try { expect((await put('river-town', listingBy(k))).status).toBe(201); } finally { globalThis.fetch = real; }
  };
  const reg = { towns: [{ id: 'faithchain' }], estates: [] };

  it('the row goes and the name its listing took is free again', async () => {
    const k = key();
    await listed(k);
    expect(await nameStatus(env, reg, 'river-town')).toMatchObject({ state: 'taken', kind: 'town' });
    const r = await del('river-town', delisting(k));
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({ ok: true, delisted: 'river-town', nameReleased: true });
    expect((await worker.fetch(new Request(`${ORIGIN}/api/towns/river-town`), env)).status).toBe(404);
    expect(await env.TOWNS.get('town:river-town')).toBeNull();
    expect(await nameStatus(env, reg, 'river-town')).toMatchObject({ state: 'free' });
  });
  it('a delisting is accepted once: the same signature again is refused', async () => {
    const k = key();
    await listed(k);
    const once = delisting(k);
    expect((await del('river-town', once)).status).toBe(200);
    await listed(k);
    const again = await del('river-town', once);
    expect(again.status).toBe(409);
    expect(await env.TOWNS.get('town:river-town')).not.toBeNull();
  });
  it.each<[string, (k: ReturnType<typeof key>, o: ReturnType<typeof key>) => unknown, number, string]>([
    ['another key, signing for itself', (_k, o) => delisting(o), 403, 'cannot delist'],
    ['another key, claiming to be the town', (k, o) => ({ ...delisting(o), signer: k.address }), 401, 'not signed by'],
    ['a stale delisting', (k) => delisting(k, { at: new Date(Date.now() - 11 * 60_000).toISOString() }), 400, 'stale'],
    ['a delisting from the future', (k) => delisting(k, { at: new Date(Date.now() + 11 * 60_000).toISOString() }), 400, 'stale'],
    ['a delisting of another town', (k) => delisting(k, { delist: 'other-town' }), 400, 'not a delisting'],
    ['an altered statement', (k) => ({ ...delisting(k), statement: { delist: 'river-town', at: new Date(Date.now() + 1000).toISOString() } }), 401, 'not signed by'],
    ['no statement', (k) => ({ signer: k.address }), 400, 'not a delisting'],
  ])('refused: %s', async (_, make, status, error) => {
    const k = key(); const o = key();
    await listed(k);
    const r = await del('river-town', make(k, o));
    expect(r.status).toBe(status);
    expect(((await r.json()) as { error: string }).error).toContain(error);
    expect(await env.TOWNS.get('town:river-town')).not.toBeNull();
    expect(await nameStatus(env, reg, 'river-town')).toMatchObject({ state: 'taken', kind: 'town' });
  });
  it('a town the directory does not list: 404', async () => {
    const k = key();
    const r = await delistTown(env, 'river-town', delisting(k));
    expect(r.status).toBe(404);
  });
});

describe('estate Homes', () => {
  it("every Home a directory town's registry names, as https origins", async () => {
    const k = key();
    const real = globalThis.fetch;
    globalThis.fetch = serving({ [DESC_URL]: descriptorFor(k) });
    try { await worker.fetch(new Request(`${ORIGIN}/api/towns/river-town`, { method: 'PUT', body: JSON.stringify(listingBy(k)) }), env); }
    finally { globalThis.fetch = real; }
    const f = (async (u: string) => {
      if (u === 'https://agent.example/api/registry') return new Response(JSON.stringify({ estates: [{ id: 'a', home: 'https://a-home.vercel.app/' }, { id: 'b', home: 'http://plain.example' }, { id: 'c' }, { id: 'd', home: 'https://stopped-home.vercel.app', status: 'stopped' }] }));
      return new Response('down', { status: 503 });
    }) as unknown as typeof fetch;
    const r = await estateHomes(env, f);
    expect(r.homes).toEqual(['https://a-home.vercel.app']);
    expect(r.towns.find((t) => t.town === 'river-town')).toMatchObject({ ok: true, estates: 4 });
    expect(r.towns.filter((t) => t.town !== 'river-town').every((t) => !t.ok)).toBe(true);
  });
});

describe('the overview (Studio)', () => {
  it('every town with its rule and its estates as it lists them', async () => {
    const k = key();
    await env.TOWNS.put('town:river-town', JSON.stringify({ id: 'river-town', name: 'River Town', chainId: 777, generation: 5, descriptor: DESC_URL, signer: k.address, services: { agent: 'https://agent.example', estates: 'https://agent.example/api/registry' }, estates: { admission: 'open', perDay: 5 }, names: { roots: [], estateRoot: 'estate' }, keyCustody: null, listedAt: 'x', updatedAt: 'x' }));
    const was = globalThis.fetch;
    globalThis.fetch = (async (u: string) => String(u) === 'https://agent.example/api/registry'
      ? new Response(JSON.stringify({ estates: [{ id: 'river-faith', home: 'https://river-faith.example/x', name: 'River Faith' }, { id: 'old', status: 'stopped' }] }))
      : new Response('{}', { status: 404 })) as typeof fetch;
    try {
      const r = await worker.fetch(new Request(ORIGIN + '/api/overview'), env);
      const j = await r.json() as any;
      const river = j.towns.find((t: any) => t.id === 'river-town');
      expect(river).toMatchObject({ source: 'directory', rule: { admission: 'open', perDay: 5 }, answered: true });
      expect(river.estates).toEqual([{ id: 'river-faith', name: 'River Faith', home: 'https://river-faith.example', status: 'running' }, { id: 'old', status: 'stopped' }]);
      expect(j.towns.some((t: any) => t.source === 'register')).toBe(true);
    } finally { globalThis.fetch = was; }
  });
});
