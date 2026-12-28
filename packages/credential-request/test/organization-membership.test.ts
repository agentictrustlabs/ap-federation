import { afterEach, describe, expect, it, vi } from 'vitest';
import { issueVcJwt } from '@agenticprimitives/verifiable-credentials';
import {
  answerOrganizationRequest, createOrganizationVerifier, issueOrganizationMember, ORGANIZATION_MEMBER,
  readRequest, signPresentations, verifyOrganizationMember, type Answer, type OrganizationContact, type OrganizationHolderPorts,
  type OrganizationIssuance, type OrganizationVerifierPorts, type PrivateMembershipRequest,
} from '../src/index.js';
import { CHAIN, issuer, NOW, OTHER_DID, VERIFIER_DID, world } from './world.js';

const workshop = `eip155:${CHAIN}:0x00000000000000000000000000000000000000d1`;
const church = `eip155:${CHAIN}:0x00000000000000000000000000000000000000c1`;
const other = `eip155:${CHAIN}:0x00000000000000000000000000000000000000c2`;
const config = { keyId: 'request-1', basePath: '/membership/ask' };
let cleanup: (() => Promise<unknown>) | undefined;
afterEach(async () => { await cleanup?.(); cleanup = undefined; });

async function scenario() {
  const w = await world();
  cleanup = w.close;
  const by = await issuer('harbor-estate.example', ORGANIZATION_MEMBER, '0x00000000000000000000000000000000000000b1');
  const scope = { organization: church, estate: `eip155:${CHAIN}:${by.facet.subjectAgent}`, issuer: by.did, holder: w.ruth.did };
  const contact: OrganizationContact = { ...scope, verifier: VERIFIER_DID, verifierAccount: workshop };
  const approval = { ...scope, membershipEpoch: 'private-grace-1', accepted: true, freshUntil: NOW + 120, active: true, approved: true, validFrom: NOW - 5, validUntil: NOW + 3600 };
  const issuing: OrganizationIssuance = {
    now: w.holder.now, currentApproval: async () => approval, authorizeIssue: async () => true, signing: by,
    allocateStatus: vi.fn(async () => ({ revocationList: by.urls.revocation, suspensionList: by.urls.suspension, index: 14 })),
  };
  const original = await issueOrganizationMember(scope, issuing);
  const packets: PrivateMembershipRequest[] = [], answers: Answer[] = [], requests = new Set<string>();
  const state = { authorized: true, governs: true, held: original as string | null, posts: 0 };
  const shared = {
    statusLists: by.urls, governedAtIssue: async () => true, governs: async () => state.governs, authorized: async () => state.authorized,
    resolveFacet: async () => ({ ok: true as const, facet: by.facet }), fetchStatusList: by.list,
  };
  const verifierPorts: OrganizationVerifierPorts = { ...w.verifierPorts, ...shared,
    deliver: async (c, packet) => { expect(c).toEqual(contact); packets.push(packet); } };
  const verifier = createOrganizationVerifier(contact, config, verifierPorts);
  const holder: OrganizationHolderPorts = { ...w.holder, ...shared,
    held: vi.fn(async () => state.held), consent: vi.fn(async () => true),
    admitOnce: async (_, digest) => { if (requests.has(digest)) return false; requests.add(digest); return true; },
    fetch: async (url, init) => {
      // No request URI, name lookup, A2A, or public holder endpoint. The signed HTTPS return is the only call.
      const m = /^https:\/\/scripture\.example\/membership\/ask\/([\w-]+)\/answer$/.exec(url);
      if (!m || init.method !== 'POST' || init.redirect !== 'manual') throw new Error('unexpected transport');
      state.posts++;
      const answer = await verifier.receive(m[1]!, new URLSearchParams(String(init.body)));
      answers.push(answer);
      return new Response(null, { status: answer.outcome === 'refused' ? 400 : 200 });
    },
  };
  return { w, by, scope, contact, approval, issuing, original, answers, state, holder, verifier, verifierPorts,
    async request() { await verifier.ask(); return packets.at(-1)!; } };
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
    const id = await t.verifier.ask();
    const opened = Array.from(t.w.open.values())[0]!;
    const query = opened.asked[0]!;
    expect(opened.asked).toEqual([{ id: expect.stringMatching(/^om_/), typeId: ORGANIZATION_MEMBER }]);
    const copiedFile = new URLSearchParams({ state: opened.state, vp_token: JSON.stringify({ [query.id]: [file] }) });
    expect((await t.verifier.receive(id, copiedFile)).outcome).toBe('refused');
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
      expect((await t.verifier.receive(id!, form)).outcome).toBe('refused');
      expect(await t.verifier.receive(id!, form)).toEqual({ outcome: 'refused', reason: 'no_open_request' });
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
    for (const change of [{ organization: other }, { verifier: OTHER_DID }, { verifier: '' }, { verifierAccount: church }, { verifierAccount: other }, { holder: t.scope.holder.replace('pkh', 'sa') }]) {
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
