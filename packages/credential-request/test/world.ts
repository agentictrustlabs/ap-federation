// Two agents and a Home on real sockets. The verifier's agent and the person's agent speak A2A 1.0 to each other; the
// request and the answer travel by plain HTTP between them, as OpenID4VP says. Every key is made here. What stands in for
// the live estate: the person's account (an ordinary key instead of an on-chain account) and the approval screen.
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createStandardA2aClient, createStandardA2aServer, type AgentCardV1 } from '@agenticprimitives/a2a/standard';
import { buildSignedClientKeyBinding, verifySignedClientKeyBinding, type SignedClientKeyBindingV1 } from '@agenticprimitives/agent-profile';
import { VC_CONTEXT_V2, bitstringStatusEntries, buildStatusListCredential, createStatusBitstring, encodeStatusList, holderKeyThumbprint, issueVcJwt, setStatusBit,
  verifyVcJwt, type VcJwtIssuerFacet } from '@agenticprimitives/verifiable-credentials';
import { recoverAddress, type Address } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { answerRequest, authorizationRequestMetadata, authorizationRequestOf, createVerifier, oid4vpCardExtension, type AskedCredential, type HolderOutcome, type HolderPorts, type OpenRequest, type TypedCheck, type VerifierPorts } from '../src/index.js';

/** A test's stand-in for the chain's verifier: a plain key's own signature. */
const testKeyVerifier = () => async ({ address, hash, signature }: { address: `0x${string}`; hash: `0x${string}`; signature: `0x${string}` }) => (await recoverAddress({ hash, signature })).toLowerCase() === address.toLowerCase();

export const CHAIN = 3432073, NOW = 1_798_000_000;
export const MEMBER = 'https://home.example/credentials/member#EstateMember', NAME = 'https://names.example/credentials/name#NameRegistered', EMAIL = 'https://home.example/credentials/email#EmailVerified';
export const VERIFIER_DID = 'did:web:scripture.example', OTHER_DID = 'did:web:other.example';
const TYPE_OF: Record<string, string> = { EstateMember: MEMBER, NameRegistered: NAME, EmailVerified: EMAIL };

export async function p256() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const j = await crypto.subtle.exportKey('jwk', kp.publicKey);
  return { jwk: { kty: 'EC' as const, crv: 'P-256' as const, x: j.x!, y: j.y! }, sign: async (m: Uint8Array) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, m as never)) };
}
export const didPkh = (a: string) => `did:pkh:eip155:${CHAIN}:${a.toLowerCase()}`;

/** An issuer with a signed, current status list. */
export async function issuer(host: string, type: string, address: Address = '0x00000000000000000000000000000000000000a1') {
  const k = await p256(), did = `did:web:${host}:a:${address}`;
  const facet: VcJwtIssuerFacet = { subjectAgent: address, keyId: type, suite: 'es256-vc-jose', publicKeyJwk: k.jwk, credentialTypes: [type] };
  const signer = { alg: 'ES256' as const, sign: k.sign, publicJwk: () => ({ x: k.jwk.x, y: k.jwk.y }) };
  const base = `https://${host}/status/${address}/${type}`;
  const urls = { revocation: base + '/r', suspension: base + '/s' };
  const bits = createStatusBitstring(), suspended = createStatusBitstring();
  let next = 0;
  return {
    did, facet, signer, urls, revoke: (i: number) => setStatusBit(bits, i, true),
    suspend: (i: number, value: boolean) => setStatusBit(suspended, i, value),
    async issue(subject: string) {
      const index = next++;
      const jwt = await issueVcJwt({ '@context': [VC_CONTEXT_V2], type: ['VerifiableCredential', type], issuer: did, validFrom: '2026-12-01T00:00:00Z', validUntil: '2027-12-01T00:00:00Z',
        credentialSubject: { id: subject }, credentialStatus: bitstringStatusEntries({ revocationList: urls.revocation, suspensionList: urls.suspension, index }) }, { facet, signer });
      return { jwt, index };
    },
    async list(url: string) {
      const purpose = url === urls.revocation ? 'revocation' as const : 'suspension' as const;
      return issueVcJwt(buildStatusListCredential({ issuerDid: did, listId: url, purpose, encodedList: await encodeStatusList(purpose === 'revocation' ? bits : suspended),
        validFrom: new Date((NOW - 3600) * 1000).toISOString(), validUntil: new Date((NOW + 3600) * 1000).toISOString() }), { facet, signer });
    },
  };
}

export async function person(home = 'https://home.example') {
  const account = privateKeyToAccount(generatePrivateKey()), key = await p256(), agent = account.address.toLowerCase() as Address;
  const signed = await buildSignedClientKeyBinding({ chainId: CHAIN, smartAgent: agent, posture: { naming: 'none' }, signer: (hash) => account.sign({ hash }),
    binding: { canonicalAgentId: `eip155:${CHAIN}:${agent}`, scope: 'holder', clientId: home, jwkThumbprint: holderKeyThumbprint(key.jwk), alg: 'ES256', custodyEpoch: 0, notBefore: NOW - 60, notAfter: NOW + 3600 } });
  return { agent, did: didPkh(agent), key, statement: signed as unknown as Record<string, unknown> };
}

export async function world() {
  const [estate, names, mail, verifierKey, otherKey] = await Promise.all([issuer('home.example', 'EstateMember'), issuer('names.example', 'NameRegistered'), issuer('home.example', 'EmailVerified'), p256(), p256()]);
  const issuers = [estate, names, mail];
  const ruth = await person();
  const [member, name, email] = await Promise.all([estate.issue(ruth.did), names.issue(ruth.did), mail.issue(ruth.did)]);
  const vault = new Map<string, string>([[MEMBER, member.jwt], [NAME, name.jwt], [EMAIL, email.jwt]]);
  let epoch = 0, clock = NOW;

  // ── the verifier's agent
  const open = new Map<string, OpenRequest>();
  const answers: Awaited<ReturnType<ReturnType<typeof createVerifier>['receive']>>[] = [];
  const verifierPorts: VerifierPorts = {
    now: () => clock, signer: verifierKey,
    store: { put: async (id, r) => { open.set(id, r); }, read: async (id) => open.get(id) ?? null, take: async (id) => { const r = open.get(id) ?? null; open.delete(id); return r; } },
    async verifyHolderKey({ holder, jwkThumbprint, statement }) {
      const s = statement as unknown as SignedClientKeyBindingV1;
      if (didPkh(s.verifyingContract) !== holder || s.chainId !== CHAIN) return false;
      return (await verifySignedClientKeyBinding(s, { currentCustodyEpoch: epoch, now: clock, expectThumbprint: jwkThumbprint, expectScope: 'holder',
        erc1271Verifier: { verifyHash: testKeyVerifier() } })).ok;
    },
    async verifyCredential(jwt): Promise<TypedCheck> {
      const p = JSON.parse(Buffer.from(jwt.split('.')[1]!, 'base64url').toString()) as { issuer: string; type: string[] };
      const by = issuers.find((i) => i.did === p.issuer && i.facet.keyId === p.type[1]);
      if (!by) return { valid: false, reason: 'issuer_not_trusted' };
      const r = await verifyVcJwt(jwt, { expectedIssuerDid: by.did, nowMs: clock * 1000, resolveFacet: async () => ({ ok: true, facet: by.facet }), fetchStatusList: (u) => by.list(u) });
      if (!r.valid || !r.statusChecked) return { valid: false, reason: r.valid ? 'status_not_checked' : r.reason };
      return { valid: true, credential: r.credential, credentialDigest: r.credentialDigest, typeId: TYPE_OF[p.type[1]!]!, holder: String((r.credential['credentialSubject'] as { id: string }).id) };
    },
  };
  const asker = createVerifier({ did: VERIFIER_DID, keyId: 'request-1', basePath: '/credentials/ask' }, verifierPorts);

  // ── the person's agent
  const asked: Parameters<HolderPorts['consent']>[0][] = [], outcomes: HolderOutcome[] = [], signedFor: { audience: string; requestDigest: string }[] = [], sent: { url: string; body: string }[] = [];
  const person0 = { answer: true, onConsent: async () => {} };
  const local = new Map<string, string>();
  const routed: HolderPorts['fetch'] = async (url, init) => {
    const u = new URL(url), at = local.get(u.origin);
    if (!at) throw new Error('unreachable');
    if (init.method === 'POST') sent.push({ url, body: String(init.body) });
    return fetch(at + u.pathname, init);
  };
  const holder: HolderPorts = {
    now: () => clock, fetch: routed, held: async (t) => vault.get(t) ?? null,
    resolveDid: async (did) => ({ id: did, verificationMethod: [{ id: did + '#request-1', type: 'JsonWebKey', controller: did, publicKeyJwk: (did === VERIFIER_DID ? verifierKey : otherKey).jwk }] }),
    async consent(q) { asked.push(q); await person0.onConsent(); return person0.answer; },
    key: { publicJwk: ruth.key.jwk, statement: async () => ruth.statement, async sign(m, a) { signedFor.push(a); return ruth.key.sign(m); } },
  };
  const card = (n: string, url: string) => ({ name: n, version: '1', description: n, capabilities: { extensions: [oid4vpCardExtension()] }, skills: [], defaultInputModes: ['text/plain'], defaultOutputModes: ['text/plain'],
    supportedInterfaces: [{ url, protocolBinding: 'JSONRPC', protocolVersion: '1.0' }] }) as unknown as AgentCardV1;
  const ruthsAgent = createStandardA2aServer({ card: card('Ruth', 'https://ruth.example/api/a2a'), canSeeTask: () => true,
    executor: { async execute(ctx) {
      const ref = authorizationRequestOf(ctx.message);
      if (!ref || 'refused' in ref) { outcomes.push({ outcome: 'refused', reason: 'request_malformed' }); await ctx.reject([{ text: 'This agent does not follow that request.' }]); return; }
      await ctx.authRequired([{ text: 'The person is being asked.' }]);
      const out = await answerRequest(ref, ruth.did, holder);
      outcomes.push(out);
      // The caller learns that it is over, not how: the answer went to the address in its own signed request.
      await ctx.complete([{ text: 'Finished.' }]);
    } } });

  const servers: Server[] = [];
  const listen = async (handle: (r: Request) => Promise<Response>) => {
    const s = createServer((req, res) => { void (async () => {
      const chunks: Buffer[] = []; for await (const c of req) chunks.push(c as Buffer);
      const r = await handle(new Request('http://local' + req.url, { method: req.method!, headers: req.headers as Record<string, string>, ...(chunks.length ? { body: Buffer.concat(chunks) } : {}) }));
      res.writeHead(r.status, Object.fromEntries([...(r.headers as unknown as Iterable<[string, string]>)])); res.end(Buffer.from(await r.arrayBuffer()));
    })().catch(() => { res.writeHead(500); res.end(); }); });
    await new Promise<void>((ok) => s.listen(0, '127.0.0.1', ok)); servers.push(s);
    return `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  };
  local.set('https://scripture.example', await listen(async (r) => {
    const m = /^\/credentials\/ask\/([\w-]+)(\/answer)?$/.exec(new URL(r.url).pathname);
    if (m && !m[2] && r.method === 'GET') { const s = await asker.serve(m[1]!); return new Response(s.body ?? null, { status: s.status, ...(s.contentType ? { headers: { 'content-type': s.contentType } } : {}) }); }
    if (m?.[2] && r.method === 'POST') { const a = await asker.receive(m[1]!, new URLSearchParams(await r.text())); answers.push(a); return Response.json({}, { status: a.outcome === 'refused' ? 400 : 200 }); }
    return new Response(null, { status: 404 });
  }));
  local.set('https://ruth.example', await listen((r) => ruthsAgent.handle(r)));
  const toRuth = createStandardA2aClient({ endpoint: 'https://ruth.example/api/a2a', fetch: ((u: string, i: RequestInit) => fetch(local.get('https://ruth.example')! + new URL(u).pathname, i)) as typeof fetch });

  return {
    ruth, asker, verifierPorts, vault, answers, asked, outcomes, signedFor, sent, open, holder, person: person0, estate, names, issuers, member, name, verifierKey, otherKey, local, toRuth,
    recover: () => { epoch++; }, later: (s: number) => { clock += s; },
    /** Scripture asks Ruth's agent over A2A, and waits for the task to end. */
    async ask(what: AskedCredential[] = [{ id: 'member', typeId: MEMBER }, { id: 'name', typeId: NAME }], alter: (r: { client_id: string; request_uri: string }) => { client_id: string; request_uri: string } = (r) => r, holderDid = ruth.did) {
      const { id, authorizationRequest } = await asker.ask(holderDid, what);
      const sentTask = await toRuth.sendMessage([{ text: 'May I see these credentials?' }], { metadata: authorizationRequestMetadata(alter(authorizationRequest)) });
      const task = sentTask.task ? await toRuth.awaitTask(sentTask.task.id, { timeoutMs: 5000, everyMs: 20 }) : undefined;
      return { id, task, answer: answers.at(-1), outcome: outcomes.at(-1) };
    },
    close: () => Promise.all(servers.map((s) => new Promise((ok) => { s.closeAllConnections(); s.close(ok); }))),
  };
}
