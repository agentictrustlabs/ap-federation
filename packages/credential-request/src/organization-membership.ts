// Spec 470 §5.1. A separate, opt-in mixed agreement. The church, its estate, the verifier and the person are distinct accounts.
// The verifier and issuer have web identities. The person needs only a private contact and a holder key.
import { jcsCanonicalize } from '@agenticprimitives/types';
import { bitstringStatusEntries, issueVcJwt, parseIssuerDidWeb, VC_CONTEXT_V2, verifyVcJwt } from '@agenticprimitives/verifiable-credentials';
import { sendDeclined, sendPresentations, signPresentations, type HolderPorts } from './holder.js';
import { b64url, didWebHost, randomToken, readRequest, type CredentialRequest } from './request.js';
import { createVerifier, type Answer, type TypedCheck, type VerifierPorts } from './verifier.js';

export const ORGANIZATION_MEMBER = 'urn:ap:OrganizationMember';

/** From trusted local policy, never learned from a request or credential. */
export interface OrganizationScope {
  readonly organization: string; // CAIP-10
  readonly estate: string;       // governing CAIP-10
  readonly issuer: string;       // this estate's did:web
  readonly holder: string;       // person's did:pkh
}
export interface OrganizationContact extends OrganizationScope {
  readonly verifier: string;         // independently trusted did:web
  readonly verifierAccount: string;  // CAIP-10 of the fourth participant
}

function validContact(c: OrganizationContact) {
  return scoped(c) && !!didWebHost(c.verifier) && c.verifier !== c.issuer &&
    account.exec(c.verifierAccount)?.[1] === account.exec(c.organization)?.[1] &&
    !c.verifierAccount.endsWith('0x' + '0'.repeat(40)) &&
    ![c.organization, c.estate, c.holder.slice('did:pkh:'.length)].includes(c.verifierAccount);
}

const claimPaths = ['/credentialSubject/organization', '/credentialSubject/member'] as const;
export const ORGANIZATION_MEMBERSHIP_PURPOSE = 'verify-organization-membership';

const account = /^eip155:([1-9][0-9]{0,15}):(0x[0-9a-f]{40})$/;
function scoped(s: OrganizationScope): boolean {
  const issuer = parseIssuerDidWeb(s.issuer);
  const org = account.exec(s.organization);
  if (!issuer || !org || !Number.isSafeInteger(Number(org[1])) || typeof s.holder !== 'string' || !s.holder.startsWith('did:pkh:')) return false;
  const person = s.holder.slice('did:pkh:'.length);
  const identities = [s.organization, s.estate, person];
  return new Set(identities).size === 3 && s.estate === `eip155:${org[1]}:${issuer.address}` &&
    identities.every(id => account.exec(id)?.[1] === org[1] && !id.endsWith('0x' + '0'.repeat(40)));
}

export interface OrganizationReservation extends OrganizationScope {
  readonly membershipEpoch: string;
  readonly profile: 'mixed';
  readonly type: typeof ORGANIZATION_MEMBER;
}

export interface OrganizationIssuance {
  now(): number;
  /** Authenticated source lookup under a private read grant. Return null on duplicate, ambiguous or missing roles.
   * Unix seconds. freshUntil bounds the read. validUntil bounds the credential and ends no later than membership. */
  currentApproval(scope: OrganizationScope): Promise<(OrganizationScope & {
    membershipEpoch: string; accepted: boolean; approved: boolean; active: boolean; freshUntil: number;
    validFrom: number; validUntil: number;
  }) | null>;
  /** Independently check this estate's mandate for this organization and type, subject control and signing release. */
  authorizeIssue(reservation: OrganizationReservation): Promise<boolean>;
  /** Reserve idempotently under this full scope and reconcile a pending issue before retrying. */
  allocateStatus(reservation: OrganizationReservation): Promise<Parameters<typeof bitstringStatusEntries>[0]>;
  signing: Parameters<typeof issueVcJwt>[1];
}

/** Only the governing estate can issue this specific fact. Never infer it from email, name or estate enrollment. */
export async function issueOrganizationMember(scope: OrganizationScope, ports: OrganizationIssuance): Promise<string> {
  const s = Object.freeze({ ...scope });
  if (!scoped(s) || parseIssuerDidWeb(s.issuer)!.address !== ports.signing.facet.subjectAgent ||
      !ports.signing.facet.credentialTypes?.includes(ORGANIZATION_MEMBER)) throw new TypeError('invalid_scope');
  const a = await ports.currentApproval(s);
  const now = ports.now();
  if (!a || a.organization !== s.organization || a.estate !== s.estate || a.holder !== s.holder || a.issuer !== s.issuer ||
      a.accepted !== true || a.active !== true || a.approved !== true || typeof a.membershipEpoch !== 'string' || !a.membershipEpoch.trim() ||
      ![a.validFrom, a.validUntil, a.freshUntil, now].every(Number.isSafeInteger) ||
      a.validFrom > now || a.validUntil <= now || a.freshUntil <= now) throw new Error('no_current_approval');
  const reservation: OrganizationReservation = Object.freeze({ ...s, membershipEpoch: a.membershipEpoch, profile: 'mixed', type: ORGANIZATION_MEMBER });
  if (await ports.authorizeIssue(reservation) !== true) throw new Error('issue_not_authorized');
  const status = bitstringStatusEntries(await ports.allocateStatus(reservation));
  if (ports.now() >= Math.min(a.validUntil, a.freshUntil)) throw new Error('no_current_approval');
  return issueVcJwt({
    '@context': [VC_CONTEXT_V2], type: ['VerifiableCredential', ORGANIZATION_MEMBER], issuer: s.issuer,
    validFrom: new Date(now * 1000).toISOString(), validUntil: new Date(a.validUntil * 1000).toISOString(),
    credentialSubject: { id: s.holder, organization: s.organization, member: true }, credentialStatus: status,
  }, ports.signing);
}

type Checks = Parameters<typeof verifyVcJwt>[1];
export interface OrganizationChecks {
  now(): number;
  /** Trusted policy for exactly this organization, estate and issuer. No holder data goes to this lookup. */
  governs(policy: Pick<OrganizationScope, 'organization' | 'estate' | 'issuer'>, type: typeof ORGANIZATION_MEMBER): Promise<boolean>;
  /** Independently authenticated issuer-side evidence at issuance. Resolve locally, never by querying a church roster. */
  governedAtIssue(policy: Pick<OrganizationScope, 'organization' | 'estate' | 'issuer'>, credentialDigest: string): Promise<boolean>;
  /** Known shared issuer lists. Never contact credential-selected URLs. */
  statusLists: { revocation: string; suspension: string };
  resolveFacet: Checks['resolveFacet'];
  fetchStatusList: NonNullable<Checks['fetchStatusList']>;
}
const policy = ({ organization, estate, issuer }: OrganizationScope) => ({ organization, estate, issuer });
const exact = (o: unknown, keys: string): o is Record<string, unknown> =>
  !!o && typeof o === 'object' && !Array.isArray(o) && Object.keys(o).sort().join(' ') === keys;

/** Checking an exported file establishes the issuer's claim. A fresh VP is still required to authenticate the holder. */
export async function verifyOrganizationMember(jwt: string, scope: OrganizationScope, ports: OrganizationChecks): Promise<TypedCheck> {
  const s = Object.freeze({ ...scope });
  const refused = { valid: false as const, reason: 'organization_membership_refused' };
  if (!scoped(s) || await ports.governs(policy(s), ORGANIZATION_MEMBER) !== true) return refused;
  const checked = await verifyVcJwt(jwt, { expectedIssuerDid: s.issuer, nowMs: ports.now() * 1000,
    resolveFacet: async (keyId, context) => {
      const found = await ports.resolveFacet(keyId, context);
      return found.ok && !found.facet.credentialTypes?.includes(ORGANIZATION_MEMBER)
        ? { ok: false, reason: 'issuer_binding_invalid' } : found;
    }, fetchStatusList: async url => {
      if (url !== ports.statusLists.revocation && url !== ports.statusLists.suspension) throw new Error('untrusted_list');
      return ports.fetchStatusList(url);
    } });
  if (!checked.valid) return { valid: false, reason: checked.reason };
  const c = checked.credential, subject = c.credentialSubject;
  // The entire document is shared. Do not release an additional claim hidden in the same subject or envelope.
  if (!checked.statusChecked || !exact(c, '@context credentialStatus credentialSubject issuer type validFrom validUntil') ||
      !Array.isArray(c['@context']) || c['@context'].length !== 1 || c['@context'][0] !== VC_CONTEXT_V2 ||
      !Array.isArray(c.type) || c.type.length !== 2 || c.type[0] !== 'VerifiableCredential' || c.type[1] !== ORGANIZATION_MEMBER ||
      !exact(subject, 'id member organization') || subject.id !== s.holder || subject.organization !== s.organization ||
      subject.member !== true || c.issuer !== s.issuer) return refused;
  const status = c.credentialStatus;
  if (!Array.isArray(status) || status.length !== 2 ||
      status[0].statusPurpose !== 'revocation' || status[0].statusListCredential !== ports.statusLists.revocation ||
      status[1].statusPurpose !== 'suspension' || status[1].statusListCredential !== ports.statusLists.suspension ||
      status[0].statusListIndex !== status[1].statusListIndex ||
      status.some(e => !exact(e, 'id statusListCredential statusListIndex statusPurpose type') || e.id !== e.statusListCredential + '#' + e.statusListIndex) ||
      await ports.governedAtIssue(policy(s), checked.credentialDigest) !== true) return refused;
  return { valid: true, credential: c, credentialDigest: checked.credentialDigest, typeId: ORGANIZATION_MEMBER, holder: s.holder };
}

/** Delivered only through an existing authorized channel. No holder URL, name, directory entry or public lookup. */
export interface PrivateMembershipRequest { salt: string; signedRequest: string }
interface ContactPorts extends OrganizationChecks {
  /** Verify a prior recipient-specific grant for this exact purpose, scope, verifier and current time. */
  authorized(contact: OrganizationContact, purpose: typeof ORGANIZATION_MEMBERSHIP_PURPOSE): Promise<boolean>;
}
async function permitted(c: OrganizationContact, ports: ContactPorts) {
  return validContact(c) && await ports.governs(policy(c), ORGANIZATION_MEMBER) === true &&
    await ports.authorized(c, ORGANIZATION_MEMBERSHIP_PURPOSE) === true;
}

/** DCQL signs the query ID. Bind it to the intended relationship without a reusable public identifier. */
async function queryId(c: OrganizationContact, salt: string) {
  const bytes = new TextEncoder().encode(jcsCanonicalize({ type: ORGANIZATION_MEMBER, organization: c.organization,
    estate: c.estate, holder: c.holder, issuer: c.issuer, verifier: c.verifier, verifierAccount: c.verifierAccount,
    purpose: ORGANIZATION_MEMBERSHIP_PURPOSE, paths: [...claimPaths], salt }));
  return 'om_' + b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}

export interface OrganizationVerifierPorts extends ContactPorts, Omit<VerifierPorts, 'verifyCredential'> {
  deliver(contact: OrganizationContact, request: PrivateMembershipRequest): Promise<void>;
}

/** The contact and scope come from the verifier's protected records. Mount only the existing direct_post return.
 * The signed request itself travels over the private contact. No public request_uri handler is needed. */
export function createOrganizationVerifier(contact: OrganizationContact, config: { keyId: string; basePath: string }, ports: OrganizationVerifierPorts) {
  const c = Object.freeze({ ...contact });
  if (!validContact(c)) throw new TypeError('invalid_contact');
  // A shared store must not allow the general-purpose verifier to take these answers under another policy.
  const namespace = queryId(c, 'store');
  const scopedId = async (id: string) => (await namespace) + ':' + id;
  const verifier = createVerifier({ ...config, did: c.verifier }, {
    now: ports.now, signer: ports.signer, verifyHolderKey: ports.verifyHolderKey,
    verifyCredential: jwt => verifyOrganizationMember(jwt, c, ports),
    store: { put: async (id, r) => ports.store.put(await scopedId(id), r),
      read: async id => ports.store.read(await scopedId(id)), take: async id => ports.store.take(await scopedId(id)) },
  });
  return {
    async ask(): Promise<string> {
      if (!await permitted(c, ports)) throw new Error('private_contact_required');
      const salt = randomToken();
      const { id } = await verifier.ask(c.holder, [{ id: await queryId(c, salt), typeId: ORGANIZATION_MEMBER }]);
      try {
        const { body } = await verifier.serve(id);
        if (!body || !await permitted(c, ports)) throw new Error('private_contact_required');
        await ports.deliver(c, { salt, signedRequest: body });
        return id;
      } catch (e) { await ports.store.take(await scopedId(id)); throw e; }
    },
    async receive(id: string, form: URLSearchParams): Promise<Answer> {
      if (!/^[A-Za-z0-9_-]{43}$/.test(id) || !await permitted(c, ports)) return { outcome: 'refused', reason: 'private_contact_required' };
      return verifier.receive(id, form);
    },
  };
}

export interface OrganizationHolderPorts extends ContactPorts, Pick<HolderPorts, 'key' | 'fetch' | 'resolveDid'> {
  /** Atomically admit this signed request once, retaining replay protection through expiry. */
  admitOnce(contact: OrganizationContact, requestDigest: string, expiresAt: number): Promise<boolean>;
  held(contact: OrganizationContact): Promise<string | null>;
  /** Display the exact church, estate, verified requester and full disclosure. Consent is specific to this digest. */
  consent(input: { contact: OrganizationContact; request: CredentialRequest; paths: typeof claimPaths; credentialDigest: string | null }): Promise<boolean>;
}

/** Shared Home or a local holder. No caller-provided URL is fetched. Only the verified HTTPS response URI receives a VP. */
export async function answerOrganizationRequest(packet: PrivateMembershipRequest, contact: OrganizationContact, ports: OrganizationHolderPorts):
  Promise<'presented' | 'declined' | 'refused' | 'not_accepted'> {
  const c = Object.freeze({ ...contact });
  if (!exact(packet, 'salt signedRequest') || typeof packet.salt !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(packet.salt) ||
      typeof packet.signedRequest !== 'string' || packet.signedRequest.length > 16384 || !await permitted(c, ports)) return 'refused';
  const { salt, signedRequest } = packet;
  const read = await readRequest(signedRequest, { clientId: 'decentralized_identifier:' + c.verifier, now: ports.now(), resolveDid: ports.resolveDid });
  if (!read.ok) return 'refused';
  const q = read.request, id = await queryId(c, salt);
  if (q.asked.length !== 1 || q.asked[0]?.id !== id || q.asked[0].typeId !== ORGANIZATION_MEMBER ||
      !q.responseUri.startsWith('https://' + q.host + '/') || q.expiresAt <= ports.now() ||
      await ports.admitOnce(c, q.requestDigest, q.expiresAt) !== true) return 'refused';
  const jwt = await ports.held(c);
  const check = jwt && await verifyOrganizationMember(jwt, c, ports);
  const approved = await ports.consent({ contact: c, request: structuredClone(q), paths: [...claimPaths], credentialDigest: check && check.valid ? check.credentialDigest : null });
  if (q.expiresAt <= ports.now() || !await permitted(c, ports)) return 'refused';
  if (approved !== true || !jwt || !check || !check.valid) {
    await sendDeclined(q, ports);
    return 'declined';
  }
  const current = await verifyOrganizationMember(jwt, c, ports);
  if (!current.valid || current.credentialDigest !== check.credentialDigest || q.expiresAt <= ports.now()) return 'refused';
  const vp = await signPresentations({ holder: c.holder, request: q, credentials: { [id]: jwt },
    holderKeyStatement: await ports.key.statement() }, ports.key, ports.now());
  if (!await permitted(c, ports) || q.expiresAt <= ports.now()) return 'refused';
  return await sendPresentations(q, vp, ports) ? 'presented' : 'not_accepted';
}
