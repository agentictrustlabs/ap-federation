import { afterEach, describe, expect, it, vi } from 'vitest';
import { createStandardA2aClient, createStandardA2aServer } from '@agenticprimitives/a2a/standard';
import { issueVcJwt } from '@agenticprimitives/verifiable-credentials';
import {
  answerOrganizationRequest, createOrganizationVerifier, fulfillOrganizationRequest, issueOrganizationMember, ORGANIZATION_MEMBER,
  readRequest, signPresentations, verifyOrganizationMember, type Answer, type OrganizationContact, type OrganizationHolderPorts,
  type OrganizationIssuance, type OrganizationVerifierPorts, type OrganizationRequestPorts, type OrganizationScope, type PrivateMembershipRequest,
} from '../src/index.js';
import { CHAIN, issuer, NOW, OTHER_DID, VERIFIER_DID, world } from './world.js';

const workshop = `eip155:${CHAIN}:0x00000000000000000000000000000000000000d1`;
const church = `eip155:${CHAIN}:0x00000000000000000000000000000000000000c1`;
const other = `eip155:${CHAIN}:0x00000000000000000000000000000000000000c2`;
const MISSING_DID = '';
const config = { keyId: 'request-1', basePath: '/membership/ask' };
let cleanup: (() => Promise<unknown>) | undefined;
afterEach(async () => { await cleanup?.(); cleanup = undefined; });

async function scenario() {
  const w = await world();
  cleanup = w.close;
  const by = await issuer('harbor-estate.example', ORGANIZATION_MEMBER, '0x00000000000000000000000000000000000000b1');
  const scope = { organization: church, estate: `eip155:${CHAIN}:${by.facet.subjectAgent}`, issuer: by.did, holder: w.ruth.did };
  const approval = { ...scope, membershipEpoch: 'private-grace-1', accepted: true, freshUntil: NOW + 120, active: true, approved: true, validFrom: NOW - 5, validUntil: NOW + 3600 };
  const issuing: OrganizationIssuance = {
    now: w.holder.now, currentApproval: async () => approval, authorizeIssue: async () => true, signing: by,
    allocateStatus: vi.fn(async () => ({ revocationList: by.urls.revocation, suspensionList: by.urls.suspension, index: 14 })),
  };
  const original = await issueOrganizationMember(scope, issuing);
  return { w, by, scope, approval, issuing, original, ...exchange(w, by, scope, original) };
}

function exchange(w: Awaited<ReturnType<typeof world>>, by: Awaited<ReturnType<typeof issuer>>,
    scope: OrganizationScope, original: string) {
  const contact: OrganizationContact = { ...scope, verifier: VERIFIER_DID, verifierAccount: workshop };
  const packets: PrivateMembershipRequest[] = [], answers: Answer[] = [], requests = new Set<string>();
  const state = { authorized: true, governs: true, held: original as string | null, posts: 0 };
  const shared = {
    statusLists: by.urls, governedAtIssue: async () => true, governs: async () => state.governs, authorized: async () => state.authorized,
    resolveFacet: async () => ({ ok: true as const, facet: by.facet }), fetchStatusList: by.list,
  };
  const verifierPorts: OrganizationVerifierPorts = { ...w.verifierPorts, ...shared,
    deliver: async (c, packet) => { expect(c).toEqual(contact); packets.push(packet); } };
  const workshopVerifier = createOrganizationVerifier(contact, config, verifierPorts);
  const holder: OrganizationHolderPorts = { ...w.holder, ...shared,
    held: vi.fn(async () => state.held), consent: vi.fn(async () => true),
    admitOnce: async (_, digest) => { if (requests.has(digest)) return false; requests.add(digest); return true; },
    fetch: async (url, init) => {
      // No request URI, name lookup, A2A, or public holder endpoint. The signed HTTPS return is the only call.
      const m = /^https:\/\/scripture\.example\/membership\/ask\/([\w-]+)\/answer$/.exec(url);
      if (!m || init.method !== 'POST' || init.redirect !== 'manual') throw new Error('unexpected transport');
      state.posts++;
      const answer = await workshopVerifier.receive(m[1]!, new URLSearchParams(String(init.body)));
      answers.push(answer);
      return new Response(null, { status: answer.outcome === 'refused' ? 400 : 200 });
    },
  };
  return { contact, answers, state, holder, workshopVerifier, verifierPorts,
    async request() { await workshopVerifier.ask(); return packets.at(-1)!; } };
}

describe('470 opt-in church membership · private contact, web estate, nameless PKH person', () => {
  it('issues just the approved church fact, checks the exported file and requires a fresh holder presentation', async () => {
    const t = await scenario();
    expect(t.by.did).not.toBe(t.w.estate.did);
    expect(t.by.facet.subjectAgent).not.toBe(t.w.estate.facet.subjectAgent);
    const file = Buffer.from(t.original).toString('utf8');
    const checked = await verifyOrganizationMember(file, t.scope, t.holder);
    expect(checked.valid).toBe(true);
    if (!checked.valid) throw new Error(checked.reason);
    expect(checked.credential.credentialSubject).toEqual({ id: t.scope.holder, organization: church, member: true });
    const id = await t.workshopVerifier.ask();
    const opened = Array.from(t.w.open.values())[0]!;
    const query = opened.asked[0]!;
    expect(opened.asked).toEqual([{ id: expect.stringMatching(/^om_/), typeId: ORGANIZATION_MEMBER }]);
    const copiedFile = new URLSearchParams({ state: opened.state, vp_token: JSON.stringify({ [query.id]: [file] }) });
    expect((await t.workshopVerifier.receive(id, copiedFile)).outcome).toBe('refused');
    const packet = await t.request();
    const clear = Buffer.from(packet.signedRequest.split('.')[1]!, 'base64url').toString();
    for (const value of [church, t.scope.holder, t.scope.issuer]) expect(clear).not.toContain(value);
    expect(await answerOrganizationRequest(packet, t.contact, t.holder)).toBe('presented');
    expect(t.holder.consent).toHaveBeenCalledWith(expect.objectContaining({ contact: t.contact, credentialDigest: checked.credentialDigest }));
    const answer = t.answers[0];
    expect(answer?.outcome).toBe('presented');
    if (answer?.outcome !== 'presented') throw new Error('no presentation');
    expect(answer.holder).toBe(t.scope.holder);
    expect(Object.values(answer.credentials)).toEqual([checked.credential]);
    expect(await answerOrganizationRequest(packet, t.contact, t.holder)).toBe('refused');
    expect(t.state.posts).toBe(1);
    expect(t.w.signedFor).toHaveLength(1);
    expect(t.w.open.size).toBe(0);
  });

  it('requires matching, current approval for three distinct agents before allocation or signing', async () => {
    const t = await scenario();
    const signer = vi.spyOn(t.by.signer, 'sign');
    for (const change of [{ organization: other }, { estate: other }, { issuer: 'did:web:other.example' },
      { holder: t.scope.holder.replace('pkh', 'sa') }, { approved: false }, { active: false }, { accepted: false }, { membershipEpoch: '' }, { freshUntil: NOW }, { validUntil: NOW }, { validFrom: NOW + 10 }]) {
      await expect(issueOrganizationMember(t.scope, { ...t.issuing, currentApproval: async () => ({ ...t.approval, ...change }) })).rejects.toThrow('no_current_approval');
    }
    for (const change of [{ organization: t.scope.estate }, { organization: t.scope.holder.slice(8) }, { organization: 'eip155:01:0xdead' }, { estate: other }]) {
      await expect(issueOrganizationMember({ ...t.scope, ...change }, t.issuing)).rejects.toThrow('invalid_scope');
    }
    await expect(issueOrganizationMember(t.scope, { ...t.issuing, authorizeIssue: async () => false })).rejects.toThrow('issue_not_authorized');
    expect(t.issuing.allocateStatus).toHaveBeenCalledTimes(1);
    expect(t.issuing.allocateStatus).toHaveBeenCalledWith({ ...t.scope, membershipEpoch: t.approval.membershipEpoch, profile: 'mixed', type: ORGANIZATION_MEMBER });
    expect(signer).not.toHaveBeenCalled();
  });

  it('refuses a different organization, a different governing estate, inactive governance and extra attributes', async () => {
    const t = await scenario();
    for (const change of [{ organization: other }, { estate: other }, { issuer: t.scope.issuer.replace('harbor-estate.', 'unknown.') }]) {
      expect((await verifyOrganizationMember(t.original, { ...t.scope, ...change }, t.holder)).valid).toBe(false);
    }
    const claims = JSON.parse(Buffer.from(t.original.split('.')[1]!, 'base64url').toString());
    for (const extra of [{ email: 'x@example.org' }, { member: false }, { organization: other }]) {
      const forged = await issueVcJwt({ ...claims, credentialSubject: { ...claims.credentialSubject, ...extra } }, t.by);
      expect((await verifyOrganizationMember(forged, t.scope, t.holder)).valid).toBe(false);
    }
    t.state.governs = false;
    expect((await verifyOrganizationMember(t.original, t.scope, t.holder)).valid).toBe(false);
    await expect(t.request()).rejects.toThrow('private_contact_required');
  });

  it('checks the church and status again at the verifier even when the right holder signs a fresh VP', async () => {
    const t = await scenario();
    const claims = JSON.parse(Buffer.from(t.original.split('.')[1]!, 'base64url').toString());
    const wrongChurch = await issueVcJwt({ ...claims, credentialSubject: { ...claims.credentialSubject, organization: other } }, t.by);
    const withoutSuspension = await issueVcJwt({ ...claims, credentialStatus: [claims.credentialStatus[0]] }, t.by);
    for (const jwt of [wrongChurch, withoutSuspension, t.w.member.jwt, t.original]) {
      const packet = await t.request();
      const read = await readRequest(packet.signedRequest, { clientId: 'decentralized_identifier:' + VERIFIER_DID,
        now: NOW, resolveDid: t.holder.resolveDid });
      if (!read.ok) throw new Error(read.reason);
      const q = read.request, [id] = q.responseUri.split('/').slice(-2);
      const presentations = await signPresentations({ request: q, holder: t.contact.holder,
        credentials: { [q.asked[0]!.id]: jwt }, holderKeyStatement: t.w.ruth.statement }, t.holder.key, NOW);
      const form = new URLSearchParams({ state: q.state, vp_token: JSON.stringify({ [q.asked[0]!.id]: [presentations[q.asked[0]!.id]] }) });
      if (jwt === t.original) t.by.revoke(14);
      expect((await t.workshopVerifier.receive(id!, form)).outcome).toBe('refused');
      expect(await t.workshopVerifier.receive(id!, form)).toEqual({ outcome: 'refused', reason: 'no_open_request' });
    }
  });

  it('never follows a status address provided by the credential and refuses missing mandate evidence', async () => {
    const t = await scenario();
    const fetchStatusList = vi.fn(t.holder.fetchStatusList);
    const ports = { ...t.holder, fetchStatusList, statusLists: { ...t.by.urls, revocation: 'https://home.example/status/other' } };
    expect((await verifyOrganizationMember(t.original, t.scope, ports)).valid).toBe(false);
    expect(fetchStatusList).not.toHaveBeenCalled();
    expect((await verifyOrganizationMember(t.original, t.scope, { ...t.holder, governedAtIssue: async () => false })).valid).toBe(false);
  });

  it('refuses missing contact, changed scope, changed salt, different verifier and invalid signatures before vault access', async () => {
    const t = await scenario();
    const packet = await t.request();
    for (const change of [{ organization: other }, { verifier: OTHER_DID }, { verifier: MISSING_DID }, { verifierAccount: church }, { verifierAccount: other }, { holder: t.scope.holder.replace('pkh', 'sa') }]) {
      expect(await answerOrganizationRequest(packet, { ...t.contact, ...change }, t.holder)).toBe('refused');
    }
    expect(await answerOrganizationRequest({ ...packet, salt: 'A'.repeat(43) }, t.contact, t.holder)).toBe('refused');
    expect(await answerOrganizationRequest({ ...packet, signedRequest: packet.signedRequest.slice(0, -5) }, t.contact, t.holder)).toBe('refused');
    t.state.authorized = false;
    expect(await answerOrganizationRequest(packet, t.contact, t.holder)).toBe('refused');
    await expect(t.request()).rejects.toThrow('private_contact_required');
    expect(t.holder.held).not.toHaveBeenCalled();
  });

  it('refuses a correctly signed request with a missing or non-HTTPS callback', async () => {
    const t = await scenario();
    const packet = await t.request();
    const [header, body] = packet.signedRequest.split('.');
    const claims = JSON.parse(Buffer.from(body!, 'base64url').toString());
    for (const response_uri of [undefined, 'http://scripture.example/answer', 'https://other.example/answer']) {
      const message = header + '.' + Buffer.from(JSON.stringify({ ...claims, response_uri })).toString('base64url');
      const signedRequest = message + '.' + Buffer.from(await t.w.verifierKey.sign(Buffer.from(message))).toString('base64url');
      expect(await answerOrganizationRequest({ ...packet, signedRequest }, t.contact, t.holder)).toBe('refused');
    }
    expect(t.holder.held).not.toHaveBeenCalled();
  });

  it('sends the same decline for refusal, absence and Estate Member alone', async () => {
    const t = await scenario();
    for (const held of [null, t.w.member.jwt, t.original]) {
      t.state.held = held;
      t.holder.consent = async () => held !== t.original;
      expect(await answerOrganizationRequest(await t.request(), t.contact, t.holder)).toBe('declined');
    }
    expect(t.answers.map(a => a.outcome)).toEqual(['declined', 'declined', 'declined']);
    expect(t.w.signedFor).toHaveLength(0);
  });

  it('rechecks expiry, issuer status and contact withdrawal after the person approves', async () => {
    const t = await scenario();
    t.holder.consent = async () => { t.state.authorized = false; return true; };
    expect(await answerOrganizationRequest(await t.request(), t.contact, t.holder)).toBe('refused');
    t.state.authorized = true;
    t.holder.consent = async () => { t.w.later(601); return true; };
    expect(await answerOrganizationRequest(await t.request(), t.contact, t.holder)).toBe('refused');
    t.holder.consent = async () => { t.by.revoke(14); return true; };
    expect(await answerOrganizationRequest(await t.request(), t.contact, t.holder)).toBe('refused');
    expect(t.w.signedFor).toHaveLength(0);
    expect(t.state.posts).toBe(0);
  });

  it('rejects a new presentation after a holder key recovery', async () => {
    const t = await scenario();
    t.w.recover();
    expect(await answerOrganizationRequest(await t.request(), t.contact, t.holder)).toBe('not_accepted');
    expect(t.answers[0]?.outcome).toBe('refused');
  });
});

async function direct() {
  const w = await world();
  cleanup = w.close;
  const by = await issuer('grace.example', ORGANIZATION_MEMBER, '0x00000000000000000000000000000000000000c1');
  const policy = { organization: church, issuerRole: 'organization' as const, issuer: by.did, issuerKeyId: by.facet.keyId };
  const scope = { ...policy, holder: w.ruth.did };
  const approval = { ...scope, membershipEpoch: 'private-grace-1', accepted: true, freshUntil: NOW + 120, active: true,
    approved: true, validFrom: NOW - 5, validUntil: NOW + 3600 };
  const request = { requestRef: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url') };
  const pending = new Set([request.requestRef]);
  const delivered: string[] = [];
  const evidence = vi.fn(async () => ({ audience: 'issuer:grace', evidenceToken: 'synthetic-release' }));
  const issuing: OrganizationRequestPorts = {
    now: w.holder.now,
    takeRequest: vi.fn(async (ref: string) => pending.delete(ref) ? { scope, expiresAt: NOW + 60 } : null),
    currentApproval: vi.fn(async () => approval),
    authorizeIssue: vi.fn(async () => true),
    allocateStatus: vi.fn(async () => ({ revocationList: by.urls.revocation, suspensionList: by.urls.suspension, index: 14 })),
    signing: { ...by, evidence },
    async deliver(ref, record, jwt) {
      expect(ref).toBe(request.requestRef);
      expect(record).toEqual(scope);
      delivered.push(jwt);
    },
  };
  return { w, by, policy, scope, approval, issuing, request, evidence, delivered };
}

describe('470 direct organization issuer · private A2A receipt and web presentation', () => {
  it('accepts one opaque request at the church, delivers privately and verifies a fresh workshop presentation', async () => {
    const t = await direct();
    const endpoint = 'https://runtime.example/agent';
    const internalErrors: unknown[] = [];
    const server = createStandardA2aServer({
      card: { name: 'Grace', description: 'Synthetic issuer', version: '1', capabilities: {}, skills: [],
        defaultInputModes: ['application/json'], defaultOutputModes: ['text/plain'],
        supportedInterfaces: [{ url: endpoint, protocolBinding: 'JSONRPC', protocolVersion: '1.0' }] },
      // Synthetic principal in place of live A2A admission. No public route.
      principal: async () => ({ agent: t.scope.holder }),
      canSeeTask: (_, principal) => principal?.agent === t.scope.holder,
      executor: { async execute(ctx) {
        if (ctx.principal?.agent !== t.scope.holder) throw new Error('no grant');
        try { await fulfillOrganizationRequest(ctx.message.parts[0]?.data, t.policy, t.issuing); }
        catch (error) { internalErrors.push(error); }
        await ctx.complete([{ text: 'Received.' }]);
      } },
    });
    const client = createStandardA2aClient({ endpoint, fetch: async (url, init) => server.handle(new Request(url, init)) });
    async function send() {
      const sent = await client.sendMessage([{ data: t.request }]);
      return client.awaitTask(sent.task!.id, { timeoutMs: 5000, everyMs: 20 });
    }
    const task = await send();
    expect(task.status.state).toBe('TASK_STATE_COMPLETED');
    expect(internalErrors).toEqual([]);
    expect(t.delivered).toHaveLength(1);
    const [jwt] = t.delivered;
    for (const secret of [church, t.scope.holder, t.by.did, t.approval.membershipEpoch, jwt!]) {
      expect(JSON.stringify(task)).not.toContain(secret);
    }
    const replay = await send();
    expect(replay.status.state).toBe(task.status.state);
    expect(replay.status.message?.parts).toEqual(task.status.message?.parts);
    expect(internalErrors).toEqual([new Error('request_refused')]);
    expect(t.delivered).toHaveLength(1);
    expect(t.issuing.allocateStatus).toHaveBeenCalledTimes(1);
    expect(t.issuing.authorizeIssue).toHaveBeenCalledWith({ ...t.scope, membershipEpoch: t.approval.membershipEpoch, profile: 'mixed', type: ORGANIZATION_MEMBER });
    expect(t.evidence).toHaveBeenCalledTimes(1);
    const x = exchange(t.w, t.by, t.scope, jwt!);
    const governs = vi.spyOn(x.holder, 'governs'), issued = vi.spyOn(x.holder, 'governedAtIssue');
    const file = await verifyOrganizationMember(jwt!, t.scope, x.holder);
    if (!file.valid) throw new Error(file.reason);
    expect(governs).toHaveBeenCalledWith(t.policy, ORGANIZATION_MEMBER);
    expect(issued).toHaveBeenCalledWith(t.policy, file.credentialDigest);
    expect(t.evidence).toHaveBeenCalledWith(expect.objectContaining({ issuer_key_id: t.by.facet.keyId,
      credential_digest: file.credentialDigest, credential_type: ORGANIZATION_MEMBER, suite: 'es256-vc-jose' }));
    expect(file.credential.issuer).toBe(t.by.did);
    expect(file.credential.credentialSubject).toEqual({ id: t.scope.holder, organization: church, member: true });
    const packet = await x.request();
    expect(await answerOrganizationRequest(packet, x.contact, x.holder)).toBe('presented');
    expect(x.answers[0]?.outcome).toBe('presented');
    expect(await answerOrganizationRequest(packet, x.contact, x.holder)).toBe('refused');
  });

  it('requires local issuer and key pins, exact private grants and fresh approval before signing', async () => {
    const t = await direct();
    const sign = vi.spyOn(t.by.signer, 'sign');
    await expect(fulfillOrganizationRequest({ ...t.request, holder: t.scope.holder }, t.policy, t.issuing)).rejects.toThrow('invalid_request');
    expect(t.issuing.takeRequest).not.toHaveBeenCalled();
    for (const change of [{ organization: other }, { issuer: t.by.did.replace('grace.', 'other.') }, { issuerKeyId: 'other' }]) {
      await expect(fulfillOrganizationRequest(t.request, t.policy,
        { ...t.issuing, takeRequest: async () => ({ scope: { ...t.scope, ...change }, expiresAt: NOW + 1 }) })).rejects.toThrow('request_refused');
    }
    await expect(fulfillOrganizationRequest(t.request, t.policy,
      { ...t.issuing, takeRequest: async () => ({ scope: t.scope, expiresAt: NOW }) })).rejects.toThrow('request_refused');
    expect(t.issuing.currentApproval).not.toHaveBeenCalled();
    await expect(issueOrganizationMember({ ...t.scope, organization: other }, t.issuing)).rejects.toThrow('invalid_scope');
    await expect(issueOrganizationMember({ ...t.scope, holder: 'did:pkh:' + church }, t.issuing)).rejects.toThrow('invalid_scope');
    await expect(issueOrganizationMember({ ...t.scope, issuerKeyId: 'wrong' }, t.issuing)).rejects.toThrow('issue_not_authorized');
    await expect(issueOrganizationMember(t.scope, { ...t.issuing, signing: t.by })).rejects.toThrow('issue_not_authorized');
    await expect(issueOrganizationMember(t.scope, { ...t.issuing, authorizeIssue: async () => false })).rejects.toThrow('issue_not_authorized');
    for (const change of [{ approved: false }, { accepted: false }, { active: false }, { issuerKeyId: 'other' }, { issuer: t.by.did.replace('grace.', 'other.') }]) {
      await expect(issueOrganizationMember(t.scope, { ...t.issuing, currentApproval: async () => ({ ...t.approval, ...change }) })).rejects.toThrow('no_current_approval');
    }
    expect(t.issuing.allocateStatus).not.toHaveBeenCalled();
    await expect(issueOrganizationMember(t.scope, { ...t.issuing, allocateStatus: async () => ({
      revocationList: t.w.estate.urls.revocation, suspensionList: t.w.estate.urls.suspension, index: 14 }) })).rejects.toThrow('untrusted_list');
    await expect(fulfillOrganizationRequest(t.request, t.policy, { ...t.issuing, signing: { ...t.by, evidence: async () => {
      t.w.later(61);
      return t.evidence();
    } } })).rejects.toThrow('no_current_approval');
    expect(sign).not.toHaveBeenCalled();
    expect(t.delivered).toEqual([]);
  });

  it('keeps agreements separate even when the estate hosts the church web identity', async () => {
    const t = await direct();
    const jwt = await issueOrganizationMember(t.scope, t.issuing);
    const x = exchange(t.w, t.by, t.scope, jwt);
    const estate = await issuer('grace.example', ORGANIZATION_MEMBER, '0x00000000000000000000000000000000000000b1');
    const legacy = { organization: church, estate: 'eip155:' + CHAIN + ':' + estate.facet.subjectAgent,
      issuer: estate.did, holder: t.scope.holder };
    const { issuerRole, issuerKeyId, ...rest } = t.approval;
    const legacyJwt = await issueOrganizationMember(legacy, { ...t.issuing, signing: estate,
      currentApproval: async () => ({ ...rest, ...legacy }),
      allocateStatus: async () => ({ revocationList: estate.urls.revocation, suspensionList: estate.urls.suspension, index: 14 }) });
    const y = exchange(t.w, estate, legacy, legacyJwt);
    expect((await verifyOrganizationMember(jwt, t.scope, { ...x.holder, statusLists: estate.urls })).valid).toBe(false);
    expect((await verifyOrganizationMember(jwt, legacy, y.holder)).valid).toBe(false);
    expect((await verifyOrganizationMember(legacyJwt, t.scope, x.holder)).valid).toBe(false);
    expect((await verifyOrganizationMember(jwt, { ...t.scope, issuer: t.by.did.replace('grace.', 'other.') }, x.holder)).valid).toBe(false);
    expect((await verifyOrganizationMember(jwt, { ...t.scope, issuerKeyId: 'other' }, x.holder)).valid).toBe(false);
    const packet = await x.request();
    expect(await answerOrganizationRequest(packet, y.contact, y.holder)).toBe('refused');
    expect(await answerOrganizationRequest(await y.request(), x.contact, x.holder)).toBe('refused');
    expect(await answerOrganizationRequest(packet, { ...t.scope, issuerKeyId: 'wrong', verifier: VERIFIER_DID, verifierAccount: workshop }, x.holder)).toBe('refused');
    expect(y.holder.held).not.toHaveBeenCalled();
    expect(x.holder.held).not.toHaveBeenCalled();
    expect(await answerOrganizationRequest(packet, x.contact, x.holder)).toBe('presented');
    expect(x.answers[0]?.outcome).toBe('presented');
    expect(await answerOrganizationRequest(await y.request(), y.contact, y.holder)).toBe('presented');
    expect(y.answers[0]?.outcome).toBe('presented');
  });

  it('checks independent trust at issue and now, suspension, reinstatement, revocation and fresh consent', async () => {
    const t = await direct();
    const jwt = await issueOrganizationMember(t.scope, t.issuing);
    const x = exchange(t.w, t.by, t.scope, jwt);
    const check = () => verifyOrganizationMember(jwt, t.scope, x.holder);
    expect((await verifyOrganizationMember(jwt, t.scope, { ...x.holder, governedAtIssue: async () => false })).valid).toBe(false);
    x.state.governs = false;
    expect((await check()).valid).toBe(false);
    await expect(x.request()).rejects.toThrow('private_contact_required');
    x.state.governs = true;
    t.by.suspend(14, true);
    expect(await check()).toMatchObject({ valid: false, reason: 'credential_suspended' });
    t.by.suspend(14, false);
    expect((await check()).valid).toBe(true);
    x.holder.consent = async () => { t.by.revoke(14); return true; };
    expect(await answerOrganizationRequest(await x.request(), x.contact, x.holder)).toBe('refused');
    expect(await check()).toMatchObject({ valid: false, reason: 'credential_revoked' });
    expect(x.state.posts).toBe(0);
  });
});
