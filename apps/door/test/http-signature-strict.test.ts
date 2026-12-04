import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { workloadIdentifierFor } from '@agenticprimitives/admission';
// STRICT RFC 9421 AT THE DOOR (audit B9 / AIMS W2 F2) — the REAL Worker handler and the REAL ledger Durable Object, driven by
// requests signed with the REAL client (`@ap-federation/personal-agent-client` `signHttpRequest` + `bindClientKey`); the chain
// is a fake JSON-RPC that answers getCode, the validator (a real ECDSA recovery), custodyEpoch() and atl:clientKeys.
//
// A request that verifies is AUTHENTICATED and then judged by admission like any other (a knock citing no evidence is refused
// at admission, not at the signature). Each twin is refused at the signature stage with 401, and the ledger names the code.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { decodeAbiParameters, decodeFunctionData, encodeAbiParameters, recoverAddress, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';
import { requestProofDigest, sha256Of, type AgenticRequestProofClaims } from '@agenticprimitives/admission';
import { agentProfileResolverAbi, clientKeyRecordRow, CLIENT_KEYS } from '@agenticprimitives/agent-profile';
import { bindClientKey, clientKeyBindingHeader, ephemeralEs256Key, signHttpRequest, CLIENT_KEY_BINDING_HEADER } from '@ap-federation/personal-agent-client';
import worker from '../src/index';
import { DoorLedgerDO } from '../src/ledger-do';
import { VALIDATOR_ABI } from '../src/account-signature';
import { isPublicRoute } from '../src/http-signature';
import { namespaceOf, sqliteState } from './sqlite-do';

const ORIGIN = 'https://door.ap-federation.faithnet.io';
const HOST = new URL(ORIGIN).host;
const CHAIN = 34348;
const VALIDATOR = '0x0B4B34b21a4E396489344cDFEe1d15F3EDE7AE4E';
const RESOLVER = '0xc86d67D5ef2ed185e26a5f97f63e506CdA4e45C1';
const BOUNDARY = 'ap-federation-door:impact-agent';
const b64url = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

function realLedger() {
  const s = sqliteState();
  const obj = new DoorLedgerDO(s.state, { RECEIPT_FULL_RECORD_DAYS: '30' });
  const rows = (q: string) => s.db.prepare(q).all() as Array<Record<string, unknown>>;
  return { ns: namespaceOf(obj), obj, receipts: () => rows('SELECT record FROM receipts').map((r) => JSON.parse(String(r.record)) as Record<string, unknown>) };
}
type Ledger = ReturnType<typeof realLedger>;
const mkEnv = (L: Ledger) => ({ PUBLIC_ORIGIN: ORIGIN, BOUNDARY_ID: BOUNDARY, RECEIVING_ESTATE: 'impact-agent', ORIGIN_A2A: 'https://origin.test.invalid/a2a', TARGET_AGENT_ID: `eip155:${CHAIN}:0x${'99'.repeat(20)}`, TARGET_RUNTIME_ID: 'urn:ap:runtime:test', CHAIN_ID: String(CHAIN), REGISTRY_ADDRESS: `0x${'48'.repeat(20)}`, UNIVERSAL_SIGNATURE_VALIDATOR: VALIDATOR, MAX_AGE_SECONDS: '86400', PROFILE_RESOLVER: RESOLVER, DOOR_SECRET: 'test-secret', FEDERATION_RPC_URL: 'https://rpc.test.invalid', LEDGER: L.ns, RECEIPT_FULL_RECORD_DAYS: '30' }) as never;

// ── the fake chain ──
interface Contract { custodian: string; epoch: number; clientKeys: string }
let contracts: Record<string, Contract> = {};
beforeEach(() => {
  contracts = {};
  vi.stubGlobal('fetch', async (_url: unknown, init?: RequestInit) => {
    const qs = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] } | Array<{ id: number; method: string; params: unknown[] }>;
    const one = async (q: { id: number; method: string; params: unknown[] }) => {
      let result: unknown = '0x';
      if (q.method === 'eth_chainId') result = `0x${CHAIN.toString(16)}`;
      else if (q.method === 'eth_getCode') result = contracts[String(q.params[0]).toLowerCase()] ? '0x6080604052' : '0x';
      else if (q.method === 'eth_call') {
        const { to, data } = q.params[0] as { to: string; data: Hex };
        if (to.toLowerCase() === VALIDATOR.toLowerCase()) {
          const d = decodeFunctionData({ abi: VALIDATOR_ABI, data });
          const [signer, hash, sig] = d.args as [string, Hex, Hex];
          const c = contracts[signer.toLowerCase()];
          let ok = false;
          try { ok = (await recoverAddress({ hash, signature: sig })).toLowerCase() === (c ? c.custodian : signer).toLowerCase(); } catch { ok = false; }
          result = encodeAbiParameters([{ type: 'bool' }], [ok]);
        } else if (to.toLowerCase() === RESOLVER.toLowerCase()) {
          const d = decodeFunctionData({ abi: agentProfileResolverAbi, data });
          const c = contracts[String(d.args?.[0]).toLowerCase()];
          result = encodeAbiParameters([{ type: 'string' }], [d.args?.[1] === CLIENT_KEYS && c ? c.clientKeys : '']);
        } else if (contracts[to.toLowerCase()] && data.startsWith('0x1626ba7e')) {                       // ERC-1271 isValidSignature
          const [hash, sig] = decodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes' }], `0x${data.slice(10)}`) as [Hex, Hex];
          let ok = false; try { ok = (await recoverAddress({ hash, signature: sig })).toLowerCase() === contracts[to.toLowerCase()]!.custodian.toLowerCase(); } catch { ok = false; }
          result = ok ? `0x1626ba7e${'0'.repeat(56)}` : `0xffffffff${'0'.repeat(56)}`;
        } else if (contracts[to.toLowerCase()] && data.startsWith('0x')) {
          result = encodeAbiParameters([{ type: 'uint64' }], [BigInt(contracts[to.toLowerCase()]!.epoch)]); // custodyEpoch()
        }
      }
      return { jsonrpc: '2.0', id: q.id, result };
    };
    const out = Array.isArray(qs) ? await Promise.all(qs.map(one)) : await one(qs);
    return new Response(JSON.stringify(out), { status: 200, headers: { 'content-type': 'application/json' } });
  });
});
afterEach(() => { vi.unstubAllGlobals(); });

// ── the real client ──
const now = () => Math.floor(Date.now() / 1000);
async function visitor(opts: { ttl?: number } = {}) {
  const account = privateKeyToAccount(generatePrivateKey());
  const key = await ephemeralEs256Key();
  const bound = await bindClientKey({ chainId: CHAIN, account: account.address, key, signDigest: (hash) => account.sign({ hash }), clientId: ORIGIN, ...(opts.ttl ? { ttlSeconds: opts.ttl } : {}) });
  return { account, key, bound, agent: `eip155:${CHAIN}:${account.address.toLowerCase()}` };
}
type Visitor = Awaited<ReturnType<typeof visitor>>;
async function proofHeader(who: PrivateKeyAccount, path: string, body: string): Promise<string> {
  const t = now(); const agent = `eip155:${CHAIN}:${who.address.toLowerCase()}`;
  const claims: AgenticRequestProofClaims = { schemaVersion: '1', principalAgentId: agent, actingAgentId: agent, runtimeId: 'urn:ap:runtime:test', sessionKeyId: who.address.toLowerCase(), delegationRefs: [], audience: ORIGIN, issuedAt: t, expiresAt: t + 120, replayId: crypto.randomUUID(), http: { method: 'POST', authority: HOST, pathAndQuery: path, bodySha256: await sha256Of(body) }, a2a: { protocolVersion: '1.0', protocolBinding: 'HTTP+JSON', operation: 'SendMessage' } };
  return b64url({ claims, signature: await who.signMessage({ message: await requestProofDigest(claims) }) });
}
interface Knock { path?: string; body?: string; proofBy?: PrivateKeyAccount; extra?: Record<string, string>; signUrl?: string; sign?: Parameters<typeof signHttpRequest>[2]; tamper?: (r: { headers: Record<string, string>; body: string }) => void; binding?: string; noSignature?: boolean }
async function knockReq(v: Visitor, o: Knock = {}): Promise<Request> {
  const path = o.path ?? '/federation/knock';
  const body = o.body ?? JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'SendMessage', params: { message: { messageId: crypto.randomUUID(), role: 'ROLE_USER', parts: [{ text: 'hello' }] } } });
  const headers: Record<string, string> = { 'content-type': 'application/json', 'x-ap-request-proof': await proofHeader(o.proofBy ?? v.account, path, body), [CLIENT_KEY_BINDING_HEADER]: o.binding ?? v.bound.header, ...(o.extra ?? {}) };
  const signed = o.noSignature ? {} : await signHttpRequest({ method: 'POST', url: o.signUrl ?? `${ORIGIN}${path}`, headers, body }, v.key, o.sign);
  const r = { headers: { ...headers, ...signed }, body };
  o.tamper?.(r);
  return new Request(`${ORIGIN}${path}`, { method: 'POST', headers: r.headers, body: r.body });
}
const send = async (L: Ledger, req: Request) => { const r = await worker.fetch(req, mkEnv(L)); return { status: r.status, body: (await r.json()) as Record<string, unknown> }; };
const lastAuthCode = (L: Ledger) => L.receipts().filter((r) => r.kind === 'door.authentication').map((r) => r.code).pop();

describe('strict RFC 9421 at the door — a real client\'s signed request', () => {
  it('VALID: a knock signed by a key the acting agent bound passes the signature AND the request proof, then admission judges it (no evidence ⇒ refused at admission, 403 with a receipt)', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await knockReq(v));
    expect(r.status).toBe(403);
    expect(r.body.reasonCodes).toContain('NO_AFFIRMATIVE_OPINION');
    expect(String(r.body.receiptRef)).toMatch(/^rcpt-/);
    expect(L.receipts().filter((x) => x.kind === 'door.authentication')).toEqual([]);
  });
  it('VALID: a write route (present) is signed too; a valid signature reaches the route', async () => {
    const L = realLedger(); const v = await visitor();
    const body = JSON.stringify({ presentation: { junk: true } });
    const headers = { 'content-type': 'application/json', [CLIENT_KEY_BINDING_HEADER]: v.bound.header };
    const req = new Request(`${ORIGIN}/federation/present`, { method: 'POST', headers: { ...headers, ...(await signHttpRequest({ method: 'POST', url: `${ORIGIN}/federation/present`, headers, body }, v.key)) }, body });
    const r = await send(L, req);
    expect([r.status, r.body.error]).toEqual([400, 'credential_presentation_malformed']);
  });
  it('accepts workload evidence only with a trusted issuer and a request signed by its holder', async () => {
    const l = realLedger(), custodian = privateKeyToAccount(generatePrivateKey()), key = await ephemeralEs256Key();
    const sa = `0x${'ad'.repeat(20)}` as Hex;
    const issued = now();
    const bind = (scope: 'service' | 'workload') => bindClientKey({ chainId: CHAIN, account: sa, key,
      signDigest: hash => custodian.sign({ hash }), clientId: ORIGIN, custodyEpoch: 1, now: issued, scope });
    const workload = await bind('workload'), bound = await bind('service');
    const rows = [clientKeyRecordRow(workload.signed.binding), clientKeyRecordRow(bound.signed.binding)];
    contracts[sa] = { custodian: custodian.address, epoch: 1, clientKeys: JSON.stringify({ v: 1, keys: [rows[0]] }) };
    const v = { account: { ...custodian, address: sa }, key, bound, agent: `eip155:${CHAIN}:${sa}` } as Visitor;
    const pair = await generateKeyPair('ES256');
    const issuer = 'https://issuer.example.org', path = '/federation/workload/verify';
    const subject = workloadIdentifierFor('eip155:' + CHAIN + ':' + v.account.address, 'faithnet.io').value;
    const holder = v.key.publicJwk();
    const token = await new SignJWT({ sub: subject, cnf: { jwk: { ...holder, alg: 'ES256' } } }).setIssuer(issuer)
      .setIssuedAt().setExpirationTime('2m').setProtectedHeader({ typ: 'wit+jwt', alg: 'ES256', kid: 'issuer-1' }).sign(pair.privateKey);
    const env = { ...(mkEnv(l) as object), RECEIVING_ESTATE: 'faithnet', WORKLOAD_ISSUER_URI: issuer,
      WORKLOAD_ISSUER_JWK: JSON.stringify({ ...await exportJWK(pair.publicKey), kid: 'issuer-1' }) } as Parameters<typeof worker.fetch>[1];
    const directory = (identities: unknown[]) => ({ fetch: async (_url: string, init: RequestInit) => { expect(init.redirect).toBe('manual'); return Response.json({ estate: 'faithnet', trustDomain: 'faithnet.io', identities }); } }) as unknown as Fetcher;
    const nativeEnv = { ...env, WORKLOAD_ISSUER_URI: undefined, WORKLOAD_ISSUER_JWK: undefined,
      WORKLOAD_DIRECTORY: directory([{ agentId: v.agent, identifier: subject }]) };
    const native = () => knockReq(v, { path, binding: workload.header });
    const verified = await worker.fetch(await native(), nativeEnv);
    expect(verified.status).toBe(200);
    expect(verified.headers.get('cache-control')).toContain('no-store');
    expect(await verified.json()).toMatchObject({ transport: { subject, holderKeyThumbprint: workload.signed.binding.jwkThumbprint,
      mechanism: 'erc1271-client-key-rfc9421', custodyEpoch: 1, bindingExpiresAt: workload.signed.binding.notAfter } });
    expect((await worker.fetch(await native(), { ...nativeEnv, WORKLOAD_DIRECTORY: directory([]) })).status).toBe(401);
    expect((await worker.fetch(await native(), { ...nativeEnv, WORKLOAD_DIRECTORY: undefined })).status).toBe(503);
    const extra = { 'workload-identity-token': token };
    const signed = () => knockReq(v, { path, binding: workload.header, extra });
    const allowed = await worker.fetch(await signed(), env);
    expect(allowed.status, JSON.stringify({ response: await allowed.clone().json(), code: lastAuthCode(l) })).toBe(200);
    expect(await allowed.json()).toMatchObject({ transport: { subject, issuer } });
    expect((await worker.fetch(await signed(), { ...env, WORKLOAD_ISSUER_JWK: undefined })).status).toBe(503);
    const changed = await knockReq(v, { path, tamper: r => { r.headers['workload-identity-token'] = token; } });
    expect((await worker.fetch(changed, env)).status).toBe(401);
    expect((await worker.fetch(await knockReq(v, { path, binding: bound.header, extra }), env)).status).toBe(401);
    const both = clientKeyBindingHeader(bound.signed, key.publicJwk(), workload.signed);
    const ordinary = () => knockReq(v, { path: '/federation/present', body: JSON.stringify({ presentation: { junk: true } }), binding: both, extra });
    contracts[sa]!.clientKeys = JSON.stringify({ v: 1, keys: [rows[1]] });
    expect((await worker.fetch(await knockReq(v, { binding: bound.header, extra }), env)).status).toBe(401);
    const reached = await worker.fetch(await ordinary(), env);
    expect((await reached.json() as { error: string }).error).toBe('credential_presentation_malformed');
    expect((await worker.fetch(await knockReq(v, { binding: workload.header, extra }), env)).status).toBe(401);
    expect((await worker.fetch(await signed(), env)).status).toBe(401);
    contracts[sa]!.clientKeys = JSON.stringify({ v: 1, keys: [] });
    expect((await worker.fetch(await ordinary(), env)).status).toBe(401);
    delete contracts[sa];
    expect((await worker.fetch(await signed(), env)).status).toBe(401);
    const health = await worker.fetch(new Request(ORIGIN + '/health'), env);
    expect(await health.json()).toMatchObject({ estateIdentity: { identifier: expect.stringMatching(/^wimse:\/\/faithnet\.io\/agent\/eip155\/34348\//) } });
  });
  it('public routes need no signature: health, credentials, challenge, receipts — and nothing else is public', async () => {
    const L = realLedger();
    expect((await worker.fetch(new Request(`${ORIGIN}/health`), mkEnv(L))).status).toBe(200);
    expect((await worker.fetch(new Request(`${ORIGIN}/federation/receipts`), mkEnv(L))).status).toBe(200);
    expect((await worker.fetch(new Request(`${ORIGIN}/federation/challenge`, { method: 'POST', body: JSON.stringify({ subject: `0x${'12'.repeat(20)}` }) }), mkEnv(L))).status).toBe(200);
    for (const [m, p] of [['POST', '/federation/knock'], ['POST', '/a2a'], ['POST', '/api/a2a'], ['POST', '/federation/present'], ['POST', '/federation/pay-ticket'], ['POST', '/federation/pay-ticket/settled'], ['POST', '/federation/receipts'], ['GET', '/anything-new']] as const) expect(isPublicRoute(m, p)).toBe(false);
  });

  it('TWIN missing signature: refused 401 authentication_required, before the request proof is read', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await knockReq(v, { noSignature: true }));
    expect([r.status, r.body.error, r.body.stage]).toEqual([401, 'authentication_required', 'http-signature']);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_ABSENT');
  });
  it('TWIN missing binding: a signature with no client-key binding is refused (the key resolves only through one)', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await knockReq(v, { tamper: (x) => { delete x.headers[CLIENT_KEY_BINDING_HEADER]; } }));
    expect([r.status, r.body.error]).toEqual([401, 'authentication_required']);
    expect(lastAuthCode(L)).toBe('CLIENT_KEY_BINDING_ABSENT');
  });
  it('TWIN wrong covered components: the body not covered (no content-digest) is refused', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await knockReq(v, { sign: { components: ['@method', '@authority', '@path', CLIENT_KEY_BINDING_HEADER, 'x-ap-request-proof'] } }));
    expect([r.status, r.body.error]).toEqual([401, 'authentication_failed']);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_COMPONENT_MISSING');
  });
  it('TWIN an x-ap header left out of the signature is refused (every header the door reads is covered)', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await knockReq(v, { sign: { components: ['@method', '@authority', '@path', 'content-digest', CLIENT_KEY_BINDING_HEADER] } }));
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_HEADER_UNCOVERED');
  });
  it('TWIN stale created: a signature made two minutes ago is refused (the strict window is 60 s)', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await knockReq(v, { sign: { now: now() - 120 } }));
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_TOO_OLD');
  });
  it('TWIN lifetime over the bound: expires − created = 120 s is refused even when fresh', async () => {
    const L = realLedger(); const v = await visitor();
    const req = await knockReq(v, { tamper: (x) => { x.headers['signature-input'] = x.headers['signature-input']!.replace(/expires=(\d+)/, (_m, e) => `expires=${Number(e) + 90}`); } });
    const r = await send(L, req);
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_LIFETIME_TOO_LONG');
  });
  it('TWIN replayed nonce: the same signed request twice — the second is refused', async () => {
    const L = realLedger(); const v = await visitor();
    const first = await knockReq(v);
    const copy = first.clone() as unknown as Request;
    expect((await send(L, first)).status).toBe(403);   // authenticated, refused at admission
    const again = await send(L, copy);
    expect(again.status).toBe(401);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_NONCE_REPLAYED');
  });
  it('TWIN body altered after signing: content-digest no longer matches the bytes that arrived', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await knockReq(v, { tamper: (x) => { x.body = x.body.replace('hello', 'pay me'); } }));
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_CONTENT_DIGEST_MISMATCH');
  });
  it('TWIN key not bound to the asserted client: a valid signature and binding for agent A, a request proof by agent B', async () => {
    const L = realLedger(); const v = await visitor(); const other = privateKeyToAccount(generatePrivateKey());
    const r = await send(L, await knockReq(v, { proofBy: other }));
    expect([r.status, r.body.stage]).toEqual([401, 'http-signature']);
    expect(lastAuthCode(L)).toBe('CLIENT_KEY_SUBJECT_MISMATCH');
  });
  it('TWIN a key the binding does not name: signed by another key under A\'s binding', async () => {
    const L = realLedger(); const v = await visitor(); const stranger = await ephemeralEs256Key();
    const r = await send(L, await knockReq({ ...v, key: stranger }));
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_KEY_UNKNOWN');
  });
  it('TWIN a binding not signed by its subject (a stranger binds their key to A) is refused on chain', async () => {
    const L = realLedger(); const v = await visitor(); const forger = privateKeyToAccount(generatePrivateKey());
    const forged = await bindClientKey({ chainId: CHAIN, account: v.account.address, key: v.key, signDigest: (hash) => forger.sign({ hash }), clientId: ORIGIN });
    const r = await send(L, await knockReq(v, { binding: forged.header }));
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('CLIENT_KEY_SIGNATURE_INVALID');
  });
  it('TWIN an EOA-class binding longer than a day is refused (its only revocation is expiry)', async () => {
    const L = realLedger(); const v = await visitor({ ttl: 2 * 86400 });
    const r = await send(L, await knockReq(v));
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('CLIENT_KEY_LIFETIME_TOO_LONG');
  });
  it('TWIN revoked / rotated key of a Smart Agent: refused after the custody epoch moved, and when its row left atl:clientKeys; admitted to admission while both hold', async () => {
    const L = realLedger(); const custodian = privateKeyToAccount(generatePrivateKey());
    const sa = `0x${'5a'.repeat(20)}` as const;
    const key = await ephemeralEs256Key();
    const bound = await bindClientKey({ chainId: CHAIN, account: sa, key, signDigest: (hash) => custodian.sign({ hash }), clientId: ORIGIN, custodyEpoch: 1 });
    const row = clientKeyRecordRow(bound.signed.binding);
    contracts[sa] = { custodian: custodian.address, epoch: 1, clientKeys: JSON.stringify({ v: 1, keys: [row] }) };
    // a Smart Agent's request proof is its custodian's signature, which the (fake) validator answers for the account
    const saAccount = { ...custodian, address: sa } as unknown as PrivateKeyAccount;
    const v = { account: saAccount, key, bound, agent: `eip155:${CHAIN}:${sa}` } as Visitor;
    expect((await send(L, await knockReq(v))).status).toBe(403);                                   // signature + proof pass; admission refuses
    contracts[sa] = { ...contracts[sa]!, clientKeys: JSON.stringify({ v: 1, keys: [] }) };           // the row removed: revoked
    expect((await send(L, await knockReq(v))).status).toBe(401);
    expect(lastAuthCode(L)).toBe('CLIENT_KEY_NOT_IN_RECORD');
    contracts[sa] = { ...contracts[sa]!, epoch: 2, clientKeys: JSON.stringify({ v: 1, keys: [row] }) }; // rotation: the epoch moved
    expect((await send(L, await knockReq(v))).status).toBe(401);
    expect(lastAuthCode(L)).toBe('CLIENT_KEY_NOT_IN_RECORD'); // the old row is not live under the new epoch either
  });
  it('TWIN wrong @authority: a request signed for another host, replayed to this door, is refused', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await knockReq(v, { signUrl: 'https://door-faithnet.ap-federation.faithnet.io/federation/knock' }));
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_INVALID');
  });
  it('TWIN algorithm downgrade: a Signature-Input claiming another algorithm is refused; so is a binding naming one the field does not verify', async () => {
    const L = realLedger(); const v = await visitor();
    const claimed = await send(L, await knockReq(v, { tamper: (x) => { x.headers['signature-input'] = `${x.headers['signature-input']};alg="hmac-sha256"`; } }));
    expect(claimed.status).toBe(401);
    expect(lastAuthCode(L)).toBe('HTTP_SIGNATURE_ALG_MISMATCH');
    const env = JSON.parse(Buffer.from(v.bound.header, 'base64url').toString()) as { binding: { binding: { alg: string } }; jwk: unknown };
    env.binding.binding.alg = 'ES256K';
    const weak = await send(L, await knockReq(v, { binding: b64url(env) }));
    expect(weak.status).toBe(401);
    expect(lastAuthCode(L)).toBe('CLIENT_KEY_JWK_MISMATCH');
  });
});

describe('the member ticket goes to the admitted agent only', () => {
  const admitFor = async (L: Ledger, agent: string) => {
    const append = (record: unknown) => L.obj.fetch(new Request('https://ledger/append', { method: 'POST', body: JSON.stringify(record) })).then((r) => r.json() as Promise<{ receiptRef: string }>);
    const adm = await append({ kind: 'admission.decision', effect: 'ADMIT', reasonCodes: ['CREDENTIAL_PREDICATE_HELD'], boundaryId: BOUNDARY, decisionId: 'dec-1', actingAgentId: agent });
    await append({ kind: 'door.credential', decisionId: 'dec-1', issuerKeyId: 'issuer-key:sd-jwt:imbnet-membership-issuer-1' });
    return adm.receiptRef;
  };
  const ticketReq = async (v: Visitor, receipt: string) => {
    const body = JSON.stringify({ payer: `0x${'22'.repeat(20)}` });
    const headers = { 'content-type': 'application/json', 'x-ap-admission-receipt': receipt, [CLIENT_KEY_BINDING_HEADER]: v.bound.header };
    return new Request(`${ORIGIN}/federation/pay-ticket`, { method: 'POST', headers: { ...headers, ...(await signHttpRequest({ method: 'POST', url: `${ORIGIN}/federation/pay-ticket`, headers, body }, v.key)) }, body });
  };
  it('the admitted agent, signing, gets its ticket', async () => {
    const L = realLedger(); const v = await visitor();
    const r = await send(L, await ticketReq(v, await admitFor(L, v.agent)));
    expect(r.status).toBe(200);
    expect(String(r.body.reference)).toMatch(/^member-/);
  });
  it('TWIN another agent holding the receipt id, signing correctly as itself, is refused', async () => {
    const L = realLedger(); const v = await visitor(); const thief = await visitor();
    const r = await send(L, await ticketReq(thief, await admitFor(L, v.agent)));
    expect(r.status).toBe(401);
    expect(lastAuthCode(L)).toBe('CLIENT_KEY_SUBJECT_MISMATCH');
  });
});
