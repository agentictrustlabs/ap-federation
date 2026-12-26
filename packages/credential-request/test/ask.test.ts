// Spec 467 P2: Scripture's agent asks Ruth's agent for her member and name credentials, over real sockets.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { Openid4vpClient } from '@openid4vc/openid4vp';
import { NOW, EMAIL, MEMBER, NAME, OTHER_DID, VERIFIER_DID, person, world } from './world.js';
import { answerRequest, authorizationRequestOf, readRequest, requestDigestOf, credentialSetOf, signRequest, OID4VP_EXTENSION_URI } from '../src/index.js';

let w: Awaited<ReturnType<typeof world>>;
beforeEach(async () => { w = await world(); });
afterEach(async () => { await w.close(); });
const BOTH = [{ id: 'member', typeId: MEMBER }, { id: 'name', typeId: NAME }];

describe('she says yes', () => {
  it('Scripture gets both credentials in one answer, and knows they are hers', async () => {
    const r = await w.ask();
    expect(r.outcome).toEqual({ outcome: 'presented', verifier: 'scripture.example', types: [MEMBER, NAME] });
    expect(r.answer).toMatchObject({ outcome: 'presented', holder: w.ruth.did, credentials: { member: { type: ['VerifiableCredential', 'EstateMember'] }, name: { type: ['VerifiableCredential', 'NameRegistered'] } } });
    expect(r.task?.status.state).toBe('TASK_STATE_COMPLETED');
    expect(w.sent).toHaveLength(1);
  });
  it('she was shown the proved verifier and exactly what it asked for; both signatures were for that approval', async () => {
    await w.ask();
    const { request, missing } = w.asked[0]!;
    expect({ missing, did: request.did, host: request.host, asked: request.asked, expiresAt: request.expiresAt }).toEqual({ missing: [], did: VERIFIER_DID, host: 'scripture.example', asked: BOTH, expiresAt: NOW + 600 });
    const approval = { audience: w.verifier.clientId, requestDigest: await requestDigestOf(request), credentialSet: await credentialSetOf({ member: w.vault.get(MEMBER)!, name: w.vault.get(NAME)! }) };
    expect(request.requestDigest).toBe(approval.requestDigest);
    expect(w.signedFor).toEqual([approval, approval]);
    // An approval covers this one request: the same verifier asking for the same things again needs another.
    for (const other of [{ nonce: 'n'.repeat(43) }, { responseUri: request.responseUri + '2' }, { asked: BOTH.slice(0, 1) }, { clientId: 'decentralized_identifier:did:web:other.example' }])
      expect(await requestDigestOf({ ...request, ...other })).not.toBe(approval.requestDigest);
    expect(await credentialSetOf({ member: w.vault.get(MEMBER)! })).not.toBe(approval.credentialSet);
  });
  it('a type named by a URN works, and one that is neither a URN nor https does not', async () => {
    const base = { did: VERIFIER_DID, keyId: 'request-1', signer: w.verifierKey, responseUri: 'https://scripture.example/r', now: NOW, nonce: 'n'.repeat(43), state: 's'.repeat(43) };
    await expect(signRequest({ ...base, asked: [{ id: 'member', typeId: 'urn:ap:EstateMembership' }] })).resolves.toMatch(/^ey/);
    for (const typeId of ['EstateMembership', 'urn:', 'http://x.example/a', 'javascript:alert(1)', 'urn:ap:a b']) await expect(signRequest({ ...base, asked: [{ id: 'member', typeId }] })).rejects.toThrow();
  });
  it('only what was asked leaves: her email credential does not', async () => {
    await w.ask();
    const token = JSON.parse(new URLSearchParams(w.sent[0]!.body).get('vp_token')!) as Record<string, string[]>;
    expect(Object.keys(token)).toEqual(['member', 'name']);
    const inside = Object.values(token).map(([vp]) => Buffer.from(vp!.split('.')[1]!, 'base64url').toString()).join();
    expect(inside).not.toContain(w.vault.get(EMAIL)!);
  });
  it('three work as well as two', async () => expect((await w.ask([...BOTH, { id: 'email', typeId: EMAIL }])).answer).toMatchObject({ outcome: 'presented', credentials: { email: {} } }));
  it('an independent OpenID4VP library reads the request the same way', async () => {
    const { authorizationRequest: ref, id } = await w.verifier.ask(w.ruth.did, BOTH);
    const jwt = (await w.verifier.serve(id)).body!;
    const parsed = new Openid4vpClient({ callbacks: {} as never }).parseOpenid4vpAuthorizationRequest({ authorizationRequest: { client_id: ref.client_id, request: jwt } as never });
    expect(parsed.type).toBe('jar');
    const claims = JSON.parse(Buffer.from(jwt.split('.')[1]!, 'base64url').toString());
    const direct = new Openid4vpClient({ callbacks: {} as never }).parseOpenid4vpAuthorizationRequest({ authorizationRequest: claims });
    expect(direct.type).toBe('openid4vp');
    expect(direct.params).toMatchObject({ response_mode: 'direct_post', dcql_query: { credentials: [{ id: 'member' }, { id: 'name' }] } });
  });
});

describe('she says no, or has none', () => {
  it('the verifier is told the same thing both times, and nothing is signed', async () => {
    w.person.answer = false;
    const declined = await w.ask();
    w.person.answer = true; w.vault.delete(NAME);
    const none = await w.ask();
    expect([declined.answer, none.answer]).toEqual([{ outcome: 'declined' }, { outcome: 'declined' }]);
    const said = w.sent.map((s) => new URLSearchParams(s.body)).map((f) => [f.get('error'), [...f.keys()].sort().join()]);
    expect(said[0]).toEqual(said[1]);
    // She is asked even when she has none, so the time it takes does not say which.
    expect(w.asked.map((a) => a.missing)).toEqual([[], [NAME]]);
    expect(w.signedFor).toHaveLength(0);
  });
  it('an approval that comes too late sends nothing', async () => {
    w.person.onConsent = async () => { w.later(600); };
    expect((await w.ask()).outcome).toEqual({ outcome: 'refused', reason: 'request_expired' });
    expect(w.sent).toHaveLength(0);
  });
});

describe('the verifier refuses', () => {
  it('a revoked credential, though she presents it in good faith', async () => {
    w.names.revoke(w.name.index);
    expect(await w.ask()).toMatchObject({ outcome: { outcome: 'not_accepted' }, answer: { outcome: 'refused', reason: 'credential_refused:credential_revoked', asked: 'name' } });
  });
  it('the same answer a second time', async () => {
    await w.ask();
    const { url, body } = w.sent[0]!;
    expect((await w.holder.fetch(url, { method: 'POST', body })).status).toBe(400);
    expect(w.answers.at(-1)).toEqual({ outcome: 'refused', reason: 'no_open_request' });
  });
  it('an answer to one request sent to another', async () => {
    await w.ask();
    const next = await w.verifier.ask(w.ruth.did, BOTH), f = new URLSearchParams(w.sent[0]!.body);
    f.set('state', w.open.get(next.id)!.state);
    expect(await w.verifier.receive(next.id, f)).toMatchObject({ outcome: 'refused', reason: 'nonce_mismatch' });
  });
  it('good credentials from an agent it did not ask', async () => {
    const boaz = await person();
    expect((await w.ask(BOTH, (r) => r, boaz.did)).answer).toEqual({ outcome: 'refused', reason: 'not_the_agent_we_asked' });
  });
  it('her credentials, copied, with somebody else’s key', async () => {
    const thief = await person();
    w.holder.key = { publicJwk: thief.key.jwk, statement: async () => thief.statement, sign: (m) => thief.key.sign(m) };
    expect((await w.ask()).answer).toMatchObject({ outcome: 'refused', reason: 'holder_key_refused' });
  });
  it('her old key, after she recovered her account', async () => {
    w.recover();
    expect((await w.ask()).answer).toMatchObject({ outcome: 'refused', reason: 'holder_key_refused' });
  });
  it.each<[string, (t: Record<string, string[]>) => unknown, string]>([
    ['one of the two', (t) => ({ member: t['member'] }), 'not_what_was_asked'],
    ['one more than was asked', (t) => ({ ...t, email: t['name'] }), 'not_what_was_asked'],
    ['each in the other’s place', (t) => ({ member: t['name'], name: t['member'] }), 'another_type'],
    ['the same one twice', (t) => ({ member: t['member'], name: t['member'] }), 'credential_repeated'],
    ['two under one name', (t) => ({ member: [...t['member']!, ...t['name']!], name: t['name'] }), 'vp_token_malformed'],
  ])('%s', async (_, change, reason) => {
    let real: { url: string; body: string } | undefined;
    const send = w.holder.fetch;
    w.holder.fetch = async (url, init) => {
      if (init.method !== 'POST') return send(url, init);
      const f = new URLSearchParams(String(init.body)); real = { url, body: '' };
      f.set('vp_token', JSON.stringify(change(JSON.parse(f.get('vp_token')!)))); return send(url, { ...init, body: f.toString() });
    };
    expect((await w.ask()).answer).toMatchObject({ outcome: 'refused', reason });
    expect(real).toBeDefined();
  });
});

describe('her agent refuses, before she is asked', () => {
  const quiet = () => expect([w.asked.length, w.sent.length, w.signedFor.length]).toEqual([0, 0, 0]);
  it('an address that is not the verifier’s own', async () => {
    for (const request_uri of ['https://evil.example/x', 'http://scripture.example/x', 'https://scripture.example.evil.example/x', 'https://u@scripture.example/x'])
      expect((await w.ask(BOTH, (r) => ({ ...r, request_uri }))).task?.status.state).toBe('TASK_STATE_REJECTED');
    quiet();
  });
  it('a request that names someone else', async () => {
    const ref = (await w.verifier.ask(w.ruth.did, BOTH)).authorizationRequest;
    w.local.set('https://other.example', w.local.get('https://scripture.example')!);
    expect(await answerRequest({ client_id: `decentralized_identifier:${OTHER_DID}`, request_uri: ref.request_uri.replace('scripture', 'other') }, w.ruth.did, w.holder)).toEqual({ outcome: 'refused', reason: 'request_not_signed_by_verifier' });
    quiet();
  });
  it('a request changed on the way, one signed by another key, and one that expired', async () => {
    const { id } = await w.verifier.ask(w.ruth.did, BOTH), jwt = w.open.get(id)!.jwt, [h, p, s] = jwt.split('.') as [string, string, string];
    const read = (t: string, now = NOW) => readRequest(t, { clientId: w.verifier.clientId, now, resolveDid: w.holder.resolveDid });
    expect((await read(jwt)).ok).toBe(true);
    const more = { ...JSON.parse(Buffer.from(p, 'base64url').toString()), response_uri: 'https://scripture.example/elsewhere' };
    expect(await read(`${h}.${Buffer.from(JSON.stringify(more)).toString('base64url')}.${s}`)).toEqual({ ok: false, reason: 'request_not_signed_by_verifier' });
    const base = { did: VERIFIER_DID, keyId: 'request-1', asked: BOTH, responseUri: 'https://scripture.example/r', now: NOW, nonce: 'n'.repeat(43), state: 's'.repeat(43) };
    expect(await read(await signRequest({ ...base, signer: w.otherKey }))).toEqual({ ok: false, reason: 'request_not_signed_by_verifier' });
    expect(await read(jwt, NOW + 700)).toEqual({ ok: false, reason: 'request_not_signed_by_verifier' });
  });
  it.each<[string, (p: Record<string, any>) => void]>([
    ['answers going elsewhere', (p) => { p['response_uri'] = 'https://evil.example/r'; }],
    ['a field it does not know', (p) => { p['transaction_data'] = ['pay']; }],
    ['optional sets of credentials', (p) => { p['dcql_query'].credential_sets = [{ options: [['member']] }]; }],
    ['credentials without proof they are hers', (p) => { p['dcql_query'].credentials[0].require_cryptographic_holder_binding = false; }],
    ['every credential of a type', (p) => { p['dcql_query'].credentials[0].multiple = true; }],
    ['another format', (p) => { p['dcql_query'].credentials[0].format = 'jwt_vc_json'; }],
    ['one type asked twice', (p) => { p['dcql_query'].credentials[1].meta = p['dcql_query'].credentials[0].meta; }],
    ['a weak nonce', (p) => { p['nonce'] = '1'; }],
  ])('a properly signed request with %s', async (_, edit) => {
    const { id } = await w.verifier.ask(w.ruth.did, BOTH), [h, p] = w.open.get(id)!.jwt.split('.') as [string, string];
    const claims = JSON.parse(Buffer.from(p, 'base64url').toString()); edit(claims);
    const input = `${h}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}`;
    const jwt = `${input}.${Buffer.from(await w.verifierKey.sign(new TextEncoder().encode(input))).toString('base64url')}`;
    expect(await readRequest(jwt, { clientId: w.verifier.clientId, now: NOW, resolveDid: w.holder.resolveDid })).toEqual({ ok: false, reason: 'request_unsupported' });
  });
  it('a message without a request is not one', () => {
    expect(authorizationRequestOf({})).toBeNull();
    expect(authorizationRequestOf({ metadata: { [OID4VP_EXTENSION_URI]: {} } })).toEqual({ refused: true });
  });
});
