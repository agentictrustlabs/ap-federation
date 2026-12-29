import { buildSignedClientKeyBinding } from '@agenticprimitives/agent-profile';
import { VC_CONTEXT_V2, bitstringStatusEntries, buildStatusListCredential, createStatusBitstring, encodeStatusList, holderKeyThumbprint, issueVcJwt, setStatusBit, type VcJwtIssuerFacet } from '@agenticprimitives/verifiable-credentials';
import { recoverAddress } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { beforeEach, describe, expect, it } from 'vitest';
import { aboutWhom, credentialCheck, holderDid, holderKeyCheck, type CheckConfig, type Trusted } from '../src/checks.js';
import worker, { AskDO } from '../src/index.js';

const CHAIN = 3432073, NOW = 1_798_300_000, HOME = 'https://home.example', RUTH = '0x' + 'ab'.repeat(20), ADDR = '0x00000000000000000000000000000000000000a1' as const;
const NAME_TYPE = 'https://names.example/credentials/NameRegistered/1';
const trusts: Trusted[] = [{ id: 'member', label: 'Member', typeId: 'urn:ap:EstateMembership', kind: 'open-badge', issuer: `did:web:home.example:a:${ADDR}`, keyId: 'k1' }, { id: 'name', label: 'Name', typeId: NAME_TYPE, kind: 'held', issuer: `did:web:names.example:a:${ADDR}`, keyId: 'k1' }];
const home = { name: 'H', origin: HOME, agents: 'https://edge.example/', chainId: CHAIN, delegationManager: ADDR, universalSignatureValidator: ADDR } as CheckConfig['home'];
async function p256() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) as CryptoKeyPair, jwkOf = async (k: CryptoKey) => await crypto.subtle.exportKey('jwk', k) as JsonWebKey, j = await jwkOf(kp.publicKey);
  return { priv: await jwkOf(kp.privateKey), jwk: { kty: 'EC' as const, crv: 'P-256' as const, x: j.x!, y: j.y! }, sign: async (m: Uint8Array) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, m as never)) };
}
const pages = new Map<string, () => Promise<string>>();
const web = (async (u: string) => { const p = pages.get(String(u)); return p ? new Response(await p()) : new Response(null, { status: 404 }); }) as unknown as typeof fetch;
async function issuer(t: Trusted) {
  const k = await p256(), host = t.issuer.split(':')[2]!, kid = `${t.issuer}#k1`, did = { id: t.issuer, verificationMethod: [{ id: kid, controller: t.issuer, type: 'JsonWebKey', publicKeyJwk: k.jwk }], assertionMethod: [kid] as string[] };
  const type = t.kind === 'open-badge' ? 'OpenBadgeCredential' : t.typeId, facet: VcJwtIssuerFacet = { subjectAgent: ADDR, keyId: 'k1', suite: 'es256-vc-jose', publicKeyJwk: k.jwk, credentialTypes: [type] };
  const signer = { alg: 'ES256' as const, sign: k.sign, publicJwk: () => ({ x: k.jwk.x, y: k.jwk.y }) }, bits = createStatusBitstring();
  const lists = { r: `https://${host}/status/r`, s: `https://${host}/status/s` };
  pages.set(`https://${host}/a/${ADDR}/did.json`, async () => JSON.stringify(did));
  for (const [purpose, url] of [['revocation', lists.r], ['suspension', lists.s]] as const) pages.set(url, async () => issueVcJwt(buildStatusListCredential({ issuerDid: t.issuer, listId: url, purpose, encodedList: await encodeStatusList(purpose === 'revocation' ? bits : createStatusBitstring()),
    validFrom: new Date((NOW - 60) * 1000).toISOString(), validUntil: new Date((NOW + 600) * 1000).toISOString() }), { facet, signer }));
  return { did, revoke: () => setStatusBit(bits, 3, true), issue: (more: Record<string, unknown>, at = lists) => issueVcJwt({ '@context': [VC_CONTEXT_V2], type: ['VerifiableCredential', type], issuer: t.issuer, validFrom: new Date((NOW - 60) * 1000).toISOString(), validUntil: new Date((NOW + 600) * 1000).toISOString(),
    credentialStatus: bitstringStatusEntries({ revocationList: at.r, suspensionList: at.s, index: 3 }), ...more } as never, { facet, signer }) };
}
const nameOf = { holder: `eip155:${CHAIN}:${RUTH}`, credentialSubject: { name: 'ruth.me', epoch: '1' } };
const check = credentialCheck({ trusts, home }, web, () => NOW * 1000);

describe('a credential this app believes', () => {
  let names: Awaited<ReturnType<typeof issuer>>;
  beforeEach(async () => { pages.clear(); names = await issuer(trusts[1]!); });
  it('is a trusted issuer\'s, current, of the type asked, and says whose it is', async () => {
    expect(await check(await names.issue(nameOf))).toMatchObject({ valid: true, typeId: NAME_TYPE, holder: holderDid(CHAIN, RUTH) });
  });
  it('is not a revoked one', async () => { const jwt = await names.issue(nameOf); names.revoke(); expect((await check(jwt)).valid).toBe(false); });
  it('is not one whose key the issuer no longer publishes for assertions', async () => { const jwt = await names.issue(nameOf); names.did.assertionMethod = []; expect((await check(jwt)).valid).toBe(false); });
  it('is not one with its status list on another host', async () => { expect((await check(await names.issue(nameOf, { r: 'https://evil.example/r', s: 'https://evil.example/s' }))).valid).toBe(false); });
  it('is not a stranger\'s, or about an account on another chain, or unreadable', async () => {
    const other = await issuer({ ...trusts[1]!, issuer: `did:web:other.example:a:${ADDR}` });
    expect(await check(await other.issue(nameOf))).toEqual({ valid: false, reason: 'issuer_not_trusted' });
    expect((await check(await names.issue({ ...nameOf, holder: `eip155:1:${RUTH}` }))).valid).toBe(false);
    expect((await check('x')).valid).toBe(false);
  });
  it('checks each type against its own row when one issuer is trusted for two', async () => {
    const both = credentialCheck({ trusts: [{ ...trusts[1]!, id: 'member', typeId: 'urn:ap:EstateMembership', kind: 'open-badge' }, trusts[1]!], home }, web, () => NOW * 1000);
    expect(await both(await names.issue(nameOf))).toMatchObject({ valid: true, typeId: NAME_TYPE });
    const badgeOnly = credentialCheck({ trusts: [{ ...trusts[1]!, id: 'member', typeId: 'urn:ap:EstateMembership', kind: 'open-badge' }], home }, web, () => NOW * 1000);
    expect((await badgeOnly(await names.issue(nameOf))).valid).toBe(false);
  });
  it('reads a badge by its achievement, never by its issuer alone', () => {
    const badge = (id: string) => ({ type: ['VerifiableCredential', 'OpenBadgeCredential'], sub: 'did:x', credentialSubject: { id: 'did:x', achievement: { id } } });
    expect(aboutWhom(badge('urn:ap:EstateMembership'), trusts[0]!, CHAIN)).toBe('did:x');
    expect(aboutWhom(badge('urn:ap:Other'), trusts[0]!, CHAIN)).toBeNull();
  });
});

describe('the key that presents', () => {
  it('is appointed by the person\'s account, at its Home, under its controllers of now', async () => {
    const account = privateKeyToAccount(generatePrivateKey()), agent = account.address.toLowerCase() as `0x${string}`, k = await p256(), jwkThumbprint = holderKeyThumbprint(k.jwk);
    const state = async (clientId = HOME, scope: 'holder' | 'service' = 'holder') => await buildSignedClientKeyBinding({ chainId: CHAIN, smartAgent: agent, posture: { naming: 'none' }, signer: (hash) => account.sign({ hash }),
      binding: { canonicalAgentId: `eip155:${CHAIN}:${agent}`, scope, clientId, jwkThumbprint, alg: 'ES256', custodyEpoch: 2, notBefore: NOW - 5, notAfter: NOW + 600 } }) as unknown as Record<string, unknown>;
    const at = (epoch: number | null) => holderKeyCheck(home, { custodyEpoch: async () => epoch, verifyHash: async ({ address, hash, signature }) => (await recoverAddress({ hash, signature })).toLowerCase() === address.toLowerCase() }, () => NOW);
    const q = { holder: holderDid(CHAIN, agent), jwk: k.jwk, jwkThumbprint, audience: 'a' };
    expect(await at(2)({ ...q, statement: await state() })).toBe(true);
    expect(await at(3)({ ...q, statement: await state() })).toBe(false);
    expect(await at(null)({ ...q, statement: await state() })).toBe(false);
    expect(await at(2)({ ...q, statement: await state('https://elsewhere.example') })).toBe(false);
    expect(await at(2)({ ...q, holder: holderDid(CHAIN, RUTH), statement: await state() })).toBe(false);
  });
});

describe('the app', () => {
  const kv = () => { const m = new Map<string, unknown>(); const s = { get: async (k: string) => m.get(k), put: async (k: unknown, v?: unknown) => { if (typeof k === 'string') m.set(k, v); else for (const [a, b] of Object.entries(k as object)) m.set(a, b); }, delete: async (k: string) => m.delete(k), deleteAll: async () => m.clear(), setAlarm: async () => {}, transaction: async (f: (t: unknown) => unknown) => f(s) }; return s; };
  it('takes an answer once, shows it only to who asked, and forgets', async () => {
    const o = new AskDO({ storage: kv() } as never, {} as never), view = 'v'.repeat(43);
    await o.open({ holder: 'h', asked: [], nonce: 'n', state: 's', jwt: 'j', expiresAt: 1 }, view, 'ruth.me');
    expect(await o.look('w'.repeat(43))).toBeNull();
    expect((await o.take())?.jwt).toBe('j'); expect(await o.take()).toBeNull();
    await o.end({ state: 'declined' }); await o.end({ state: 'presented' });
    expect(await o.look(view)).toMatchObject({ state: 'declined', name: 'ruth.me' });
    await o.alarm(); expect(await o.look(view)).toBeNull();
  });
  it('publishes its public key only, and refuses a page from elsewhere', async () => {
    const key = await p256(), env = { CHECK_CONFIG: JSON.stringify({ host: 'check.example', appName: 'Check', home, trusts, names: {} }), REQUEST_KEY: JSON.stringify(key.priv), HOME_RPC_URL: 'https://rpc.example', ASKS: {} } as never;
    const did = await (await worker.fetch(new Request('https://check.example/.well-known/did.json'), env)).text();
    expect(did).toContain(key.jwk.x); expect(did).not.toContain(key.priv.d!); expect(did).not.toContain('"d"');
    expect((await worker.fetch(new Request('https://check.example/api/asks', { method: 'POST', headers: { origin: 'https://evil.example' }, body: '{}' }), env)).status).toBe(403);
    const html = await worker.fetch(new Request('https://check.example/'), env);
    expect(html.headers.get('content-security-policy')).toContain("script-src 'self'");
    expect((await worker.fetch(new Request('https://check.example/ask/short'), env)).status).toBe(404);
  });
});
