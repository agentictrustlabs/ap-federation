// CREDENTIAL CHECK: an outside app asks a person's agent for two credentials they hold (Ring 0 spec 467).
//
//   GET  /                        the page
//   POST /api/asks {name}         read which account the name is, open a request, tell that person's agent over A2A
//   GET  /api/asks/:id?view=…     what came of it, for the browser that asked
//   GET  /.well-known/did.json    this app's key
//   GET  /ask/:id                 the signed request, for the person's agent
//   POST /ask/:id/answer          the answer, taken once
//
// Each request is its own object, and everything in it is deleted when it ends. This app keeps no list of people.
import { createStandardA2aClient } from '@agenticprimitives/a2a/standard';
import { AgentNamingClient } from '@agenticprimitives/agent-naming';
import { createClassifiedHashVerifier, createViemChainProvider } from '@agenticprimitives/chain-state-viem';
import { OID4VP_EXTENSION_URI, authorizationRequestMetadata, createVerifier, type Answer, type OpenRequest, type RequestStore, type SignPort } from '@ap-federation/credential-request';
import { DurableObject } from 'cloudflare:workers';
import { createPublicClient, http } from 'viem';
import { credentialCheck, holderDid, holderKeyCheck, type AccountReads, type CheckConfig } from './checks.js';
import { page } from './page.js';

export interface Env {
  ASKS: DurableObjectNamespace<AskDO>;
  ASK_LIMIT?: { limit(o: { key: string }): Promise<{ success: boolean }> };
  CHECK_CONFIG: string;
  REQUEST_KEY: string;
  HOME_RPC_URL: string;
}
const KEY_ID = 'request-1', KEEP_MS = 10 * 60_000;
export interface Shown { state: 'waiting' | 'presented' | 'declined' | 'refused'; name: string; reason?: string; seconds?: number; credentials?: { id: string; label: string; issuer: string; until?: string; says: string }[] }

/** One request, from asking to its end. `take` is one call of one object, so an answer is taken once. */
export class AskDO extends DurableObject {
  async open(r: OpenRequest, view: string, name: string) {
    await this.ctx.storage.put({ request: r, view, askedAt: Date.now(), shown: { state: 'waiting', name } satisfies Shown });
    await this.ctx.storage.setAlarm(Date.now() + KEEP_MS);
  }
  async read(): Promise<OpenRequest | null> { return await this.ctx.storage.get<OpenRequest>('request') ?? null; }
  async take(): Promise<OpenRequest | null> {
    return this.ctx.storage.transaction(async (t) => { const r = await t.get<OpenRequest>('request') ?? null; if (r) await t.delete('request'); return r; });
  }
  async end(shown: Omit<Shown, 'name' | 'seconds'>) {
    const now = await this.ctx.storage.get<Shown>('shown'), askedAt = await this.ctx.storage.get<number>('askedAt');
    // The first end stands: a late or repeated answer changes nothing the browser has seen.
    if (now?.state === 'waiting') await this.ctx.storage.put('shown', { ...shown, name: now.name, seconds: Math.round((Date.now() - askedAt!) / 1000) } satisfies Shown);
  }
  async look(view: string): Promise<Shown | null> {
    return view.length === 43 && await this.ctx.storage.get<string>('view') === view ? await this.ctx.storage.get<Shown>('shown') ?? null : null;
  }
  override async alarm() { await this.ctx.storage.deleteAll(); }
}

type Jwk = JsonWebKey & { kty: string; crv: string; x: string; y: string; d?: string };
const configOf = (env: Env) => { const c = JSON.parse(env.CHECK_CONFIG) as CheckConfig; if (!c.host || c.trusts?.length < 1) throw Error('not configured'); return c; };
const keyOf = (env: Env) => { const j = JSON.parse(env.REQUEST_KEY) as Jwk; if (j.crv !== 'P-256' || !j.d) throw Error('not configured'); return j; };
async function signer(env: Env): Promise<SignPort> {
  const { kty, crv, x, y, d } = keyOf(env);
  const key = await crypto.subtle.importKey('jwk', { kty, crv, x, y, d }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return { sign: async (m) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, m as BufferSource)) };
}
function namesRpc(env: Env, c: CheckConfig): string {
  if (c.names.rpcUrl) return c.names.rpcUrl;
  if (c.names.chainId !== c.home.chainId) throw Error('not configured');
  return env.HOME_RPC_URL;
}
const didOf = (c: CheckConfig) => `did:web:${c.host}`;
export function didDocument(c: CheckConfig, { kty, crv, x, y }: Jwk) {
  const id = didOf(c), kid = `${id}#${KEY_ID}`;
  return { '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/jwk/v1'], id, verificationMethod: [{ id: kid, type: 'JsonWebKey', controller: id, publicKeyJwk: { kty, crv, x, y } }], authentication: [kid], assertionMethod: [kid] };
}
/** Fresh transport for each call: viem joins reads across requests by address otherwise, and a Worker may not. */
function accountReads(env: Env, home: CheckConfig['home']): AccountReads {
  const client = createPublicClient({ transport: http(env.HOME_RPC_URL, { key: crypto.randomUUID(), batch: false, retryCount: 1, timeout: 8_000 }) });
  const provider = createViemChainProvider({ source: 'credential-check', delegationManager: home.delegationManager, universalSignatureValidator: home.universalSignatureValidator, client: client as never });
  const signatures = createClassifiedHashVerifier(client as never);
  return { verifyHash: (a) => signatures.verifyHash(a), custodyEpoch: async (account) => { const e = (await provider.readCustodyEpoch(account)).value.custodyEpoch; return e === null ? null : Number(e); } };
}
const says = (id: string, vc: Record<string, unknown>) => {
  const s = vc.credentialSubject as Record<string, unknown>;
  return id === 'name' ? String(s.name) : String(vc.name ?? '');
};

const text = { 'content-type': 'text/plain; charset=utf-8' };
const secure = { 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store' };
const json = (v: unknown, status = 200) => Response.json(v, { status, headers: secure });
const ID = /^[A-Za-z0-9_-]{43}$/;

async function route(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url), c = configOf(env), at = (id: string) => env.ASKS.get(env.ASKS.idFromName(id));
  if (request.method === 'GET' && url.pathname === '/') return new Response(page(c), { headers: { ...secure, 'content-type': 'text/html; charset=utf-8',
    'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'" } });
  if (request.method === 'GET' && url.pathname === '/app.js') { const { script } = await import('./page.js'); return new Response(script, { headers: { ...secure, 'content-type': 'text/javascript; charset=utf-8' } }); }
  if (request.method === 'GET' && url.pathname === '/.well-known/did.json') return json(didDocument(c, keyOf(env)));

  const now = () => Math.floor(Date.now() / 1000);
  let view = '', name = '';
  const store: RequestStore = { put: (id, r) => at(id).open(r, view, name), read: (id) => at(id).read() as Promise<OpenRequest | null>, take: (id) => at(id).take() as Promise<OpenRequest | null> };
  const verifier = createVerifier({ did: didOf(c), keyId: KEY_ID, basePath: '/ask' }, { now, store, signer: await signer(env),
    verifyHolderKey: holderKeyCheck(c.home, accountReads(env, c.home), now), verifyCredential: credentialCheck(c, fetch, Date.now) });

  if (request.method === 'POST' && url.pathname === '/api/asks') {
    if (request.headers.get('origin') !== `https://${c.host}`) return json({ error: 'forbidden' }, 403);
    if (env.ASK_LIMIT && !(await env.ASK_LIMIT.limit({ key: request.headers.get('cf-connecting-ip') ?? 'none' })).success) return json({ error: 'Too many requests. Try again in a minute.' }, 429);
    const body = await request.text(), input = body.length <= 512 ? JSON.parse(body) as { name?: unknown } : {};
    name = typeof input.name === 'string' ? input.name.trim().toLowerCase() : '';
    if (!/^[a-z0-9][a-z0-9-]{0,61}\.me$/.test(name)) return json({ error: 'Type a name that ends in .me.' }, 400);
    const agent = await new AgentNamingClient({ ...c.names, rpcUrl: namesRpc(env, c) } as never).resolveName(name);
    if (!agent) return json({ error: `No one is registered as ${name}.` }, 404);
    view = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
    const { id, authorizationRequest } = await verifier.ask(holderDid(c.home.chainId, agent), c.trusts.map(({ id, typeId }) => ({ id, typeId })));
    try {
      const to = createStandardA2aClient({ endpoint: c.home.agents + encodeURIComponent(name), fetch: (u, i) => fetch(u, { ...i, redirect: 'manual', signal: AbortSignal.timeout(20_000) }) });
      await to.sendMessage([{ text: `${c.appName} asks to see ${c.trusts.map((t) => t.label).join(' and ')}.` }], { metadata: authorizationRequestMetadata(authorizationRequest), extensions: [OID4VP_EXTENSION_URI] } as never);
    } catch (e) {
      console.warn(JSON.stringify({ kind: 'agent_unreached', reason: (e as Error).message.slice(0, 200) }));
      await at(id).take();
      return json({ error: `${name}'s agent did not take the request.` }, 502);
    }
    return json({ id, view });
  }
  const mine = /^\/api\/asks\/([^/]+)$/.exec(url.pathname);
  if (request.method === 'GET' && mine && ID.test(mine[1]!)) { const s = await at(mine[1]!).look(url.searchParams.get('view') ?? ''); return s ? json(s) : json({ error: 'not_found' }, 404); }

  const ask = /^\/ask\/([^/]+)(\/answer)?$/.exec(url.pathname);
  if (!ask || !ID.test(ask[1]!)) return new Response('Not found', { status: 404, headers: text });
  const id = ask[1]!;
  if (!ask[2] && request.method === 'GET') { const r = await verifier.serve(id); return new Response(r.body ?? null, { status: r.status, headers: { ...secure, ...(r.contentType ? { 'content-type': r.contentType } : {}) } }); }
  if (ask[2] && request.method === 'POST') {
    const body = await request.text();
    if (body.length > 256 * 1024) return json({}, 413);
    const a: Answer = await verifier.receive(id, new URLSearchParams(body));
    if (a.outcome === 'refused') console.warn(JSON.stringify({ kind: 'answer_refused', reason: a.reason, asked: a.asked }));
    // No open request: this answer belongs to nothing, so it ends nothing.
    if (!(a.outcome === 'refused' && a.reason === 'no_open_request')) await at(id).end(a.outcome === 'presented'
      ? { state: 'presented', credentials: c.trusts.map((t) => { const vc = a.credentials[t.id]!; return { id: t.id, label: t.label, issuer: t.issuer.split(':')[2]!, says: says(t.id, vc), ...(typeof vc.validUntil === 'string' ? { until: vc.validUntil } : {}) }; }) }
      : a.outcome === 'declined' ? { state: 'declined' } : { state: 'refused', reason: a.reason });
    return json({}, a.outcome === 'refused' ? 400 : 200);
  }
  return new Response('Not found', { status: 404, headers: text });
}
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try { return await route(request, env); }
    catch (e) { console.error(JSON.stringify({ kind: 'failed', reason: (e as Error).message.slice(0, 200) })); return json({ error: 'Something went wrong. Try again.' }, 500); }
  },
};
