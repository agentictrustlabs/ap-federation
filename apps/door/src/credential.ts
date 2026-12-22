// THE DOOR'S `predicate` GRADE (spec 443 W5; Ring 0 zkID Z1–Z3 at the door) — a visitor proves, in zero knowledge, that a
// credential she holds satisfies what THIS door asks ("over 18"), bound to THIS door's challenge, under an issuer this
// door resolves through the chain; with a nullifier (one visit per audience) and the issuer's live-credential status
// when the policy says so. The door builds the proof request from ITS OWN policy (the register's `credentialProofs`
// for this door), never from the presentation; the verifier is the Node service beside the Worker (the keys do not
// fit here), reached as one mechanism per deployment (ADR-0013): the Container binding, or VERIFIER_URL — never both.
// What the door keeps: a reference `credential:<issuerKeyId>:presentation:<digest>` in `entitlementRefs`, the facet,
// the predicate digest, the nullifier grade and the status sequence on the receipt. Never a claim, never the person.
import { CREDENTIAL_PRESENTATION_REF, sha256Of, type CredentialPresentationEvaluatorDeps, type CredentialPresentationVerdict } from '@agenticprimitives/admission';
import { compileOpenAcPredicates, OPENAC_SUITE, type PredicateClaimV1, type PrivatePresentationV1, type ProofRequestV1 } from '@agenticprimitives/privacy-credentials';
import { intentDigest } from '@agenticprimitives/delegation';
import type { Hex } from 'viem';

export interface DoorCredentialPolicy {
  predicates: PredicateClaimV1[];
  claimSchema: string[];
  vcSize: '1k' | '2k' | '4k' | '8k';
  acceptedVersions: string[];
  /** `windowSeconds`: one visit per audience per window (the store forgets the value after it); absent ⇒ a year. */
  nullifier?: { require: boolean; grade: 'asserted' | 'in-circuit'; windowSeconds?: number };
  status?: 'required' | 'none';
  maxAgeSeconds?: number;
  /** THE TRUST SET: the register issuers (by id) whose facets this door accepts a credential under. Absent ⇒ none — a door
   *  that names no issuer accepts no credential (fail closed; the register validator requires the list). */
  issuers?: string[];
  /** WHAT IT ASKS FOR (spec 445 / DATA-7): the credential type(s) this door wants — stated in the register, sent in
   *  every proof request and enforced by the suite against the types the issuer's facet is SA-signed for. Absent ⇒ the
   *  verifier refuses every presentation (`credential_type_unstated`): a door that names no type accepts no credential. */
  credentialTypes?: string[];
}

/** The issuers this door's policy accepts, by id — the only facets the verifier is ever handed. */
export function acceptedIssuers(policy: DoorCredentialPolicy | null, issuers: RegisterIssuer[]): RegisterIssuer[] {
  const ids = new Set(policy?.issuers ?? []);
  return issuers.filter((i) => ids.has(i.id));
}
/** The issuer whose facet a presentation names, among those the door accepts — or null, which refuses before any proof is read. */
export function issuerOfKey(accepted: RegisterIssuer[], issuerKeyId: string): RegisterIssuer | null {
  return accepted.find((i) => (i.facets ?? []).some((f) => f.keyId === issuerKeyId)) ?? null;
}

export interface RegisterIssuer {
  id: string; estate: string; sa: string; chainId: number;
  attestationRegistry?: string; universalSignatureValidator?: string; rpcEnv?: string;
  /** The account that SIGNS this issuer's row on neutral ground when it is not the issuer itself (spec 444). Generation 4 keys a
   *  row by `(issuerId, signer)`, so the verifier reads THIS signer's row (default: the issuer SA) — never another's. */
  rowSigner?: string;
  /** `credentialTypes` rides INSIDE the SA-signed facet (spec 445 / DATA-7): a facet signed before 2026-11-10 carries
   *  none and is refused `credential_type_unbound` until its issuer re-publishes it. */
  facets?: Array<{ keyId: string; attestation?: string; document?: { facet: { keyId: string; subjectAgent: string; credentialTypes?: string[] }; facetHash: string; signature: string } }>;
}

/** What the presenter POSTs to `/federation/present` ahead of the knock: `{ presentation: PrivatePresentationV1 }`. An OpenAC
 *  bundle is tens of kilobytes — more than an HTTP header may carry through the edge — so the door holds it under the
 *  reference it derives, and the knock's `x-ap-credential-presentation` header carries that reference alone. */
export interface CredentialPresentV1 { presentation: PrivatePresentationV1 }

export function parsePresentation(o: unknown): { ok: true; presentation: PrivatePresentationV1; issuerKeyId: string } | { ok: false; code: 'malformed' | 'suite' } {
  const p = (o as CredentialPresentV1 | null)?.presentation;
  if (!p || p.type !== 'PrivatePresentationV1' || typeof p.payload !== 'string') return { ok: false, code: 'malformed' };
  if (p.suite !== OPENAC_SUITE) return { ok: false, code: 'suite' };
  let payload: { issuerKeyId?: unknown };
  try { payload = JSON.parse(p.payload) as typeof payload; } catch { return { ok: false, code: 'malformed' }; }
  if (typeof payload.issuerKeyId !== 'string' || !/^[A-Za-z0-9_.:-]+$/.test(payload.issuerKeyId)) return { ok: false, code: 'malformed' };
  return { ok: true, presentation: p, issuerKeyId: payload.issuerKeyId };
}

/** The knock's header: the reference `/federation/present` answered with — nothing else is accepted there. */
export function parsePresentationRef(raw: string | null): { ref: string; issuerKeyId: string } | null | { malformed: true } {
  if (!raw) return null;
  const m = CREDENTIAL_PRESENTATION_REF.exec(raw.trim());
  return m ? { ref: raw.trim(), issuerKeyId: m[1]! } : { malformed: true };
}

/** The reference the door derives for what it received — the evaluator resolves it back to the same bytes. */
export async function presentationRef(issuerKeyId: string, presentation: PrivatePresentationV1): Promise<string> {
  return `credential:${issuerKeyId}:presentation:${(await sha256Of(JSON.stringify(presentation))).slice(7, 39)}`;
}

/** The proof request as THIS door asks it: its policy, its audience, the challenge it issued — and WHAT IT TRUSTS
 *  (spec 445 / DATA-7), both from the register and neither from the presentation: `credentialTypes` is the policy's
 *  own list, `acceptedIssuers` the Smart Agents of the issuers the policy names by id (`credentialProofs.issuers` →
 *  `credentials.issuers[].sa`). There is no default: a policy with no type, or no issuer, yields a request the suite
 *  refuses (`credential_type_unstated` / `issuer_trust_unstated`). */
export function proofRequestFor(policy: DoorCredentialPolicy, origin: string, challenge: { nonce: string; audience: string }, issuers: RegisterIssuer[]): ProofRequestV1 {
  const trusted = [...new Set(acceptedIssuers(policy, issuers).map((i) => i.sa.toLowerCase()))] as Hex[];
  return {
    type: 'ProofRequestV1', suite: OPENAC_SUITE, verifierId: new URL(origin).host, requestedClaims: [], predicates: policy.predicates, nonce: challenge.nonce, audience: challenge.audience,
    openac: { claimSchema: policy.claimSchema, vcSize: policy.vcSize, acceptedVersions: policy.acceptedVersions },
    ...(policy.credentialTypes?.length ? { credentialTypes: [...policy.credentialTypes] } : {}),
    ...(trusted.length ? { acceptedIssuers: trusted } : {}),
  };
}

/** The digest of the predicate PROGRAM the door asked (the compiled DSL, canonical): what the holder's wire names and
 *  the receipt cites. Computed from the door's own request, never read from the presentation. */
export function predicateDigestOf(request: unknown): Hex {
  const compiled = compileOpenAcPredicates((request as ProofRequestV1).predicates);
  if (!compiled.ok) throw new Error(`the door's own predicate program does not compile: ${compiled.detail}`);
  return intentDigest(compiled.expression);
}

export interface CredentialReceiptFacts {
  ref: string;
  issuerKeyId: string;
  predicateDigest: string;
  nullifierGrade: string | null;
  statusSequence: number | null;
  verifierPlacement: string | null;
}

/** Project a held predicate into the receipt. Its raw nullifier is scoped to the verifier. */
export function credentialReceiptFacts(ref: string, issuerKeyId: string, evidenceRefs: string[], verifierPlacement: string | null): CredentialReceiptFacts {
  const value = (field: string) => {
    const prefix = `credential:${issuerKeyId}:${field}:`;
    return evidenceRefs.find(entry => entry.startsWith(prefix))?.slice(prefix.length);
  };
  const sequence = value('status-sequence');
  return { ref, issuerKeyId, predicateDigest: value('predicate') ?? '', nullifierGrade: value('nullifier')?.split(':')[0] ?? null,
    statusSequence: sequence !== undefined && /^\d+$/.test(sequence) && Number.isSafeInteger(Number(sequence)) ? Number(sequence) : null,
    verifierPlacement };
}

/** The estate origin receives only these three facts from the credential evaluator. */
export function originPredicateHeader(facts: CredentialReceiptFacts): string {
  return `${facts.issuerKeyId}:${facts.predicateDigest}@${facts.statusSequence ?? '-'}`;
}

export interface VerifierClient {
  placement: 'container' | 'url';
  /** POST /verify on the Node verifier. Throws when it cannot be reached — the evaluator turns that into INDETERMINATE. */
  verify(body: unknown): Promise<CredentialPresentationVerdict & { verifier?: { placement: string; sdk: string; bundleVersion: string; ms: number } }>;
  health(): Promise<{ ok: boolean; status: number; body: unknown }>;
}

/** ONE mechanism per deployment: the Container binding, or a URL — a door configured with both is misconfigured and
 *  says so rather than picking. */
export function verifierClient(env: { VERIFIER?: DurableObjectNamespace; VERIFIER_URL?: string; VERIFIER_SECRET?: string; BOUNDARY_ID: string }): VerifierClient | { error: string } {
  const url = (env.VERIFIER_URL ?? '').trim();
  if (url && env.VERIFIER) return { error: 'both VERIFIER (the Container binding) and VERIFIER_URL are set — one mechanism per deployment' };
  if (!url && !env.VERIFIER) return { error: 'no verifier is configured: neither the VERIFIER Container binding nor VERIFIER_URL is configured' };
  if (!env.VERIFIER_SECRET) return { error: 'VERIFIER_SECRET is not set' };
  const secret = env.VERIFIER_SECRET;
  const send = async (path: string, init?: RequestInit) => {
    const headers = { 'content-type': 'application/json', authorization: `Bearer ${secret}` };
    if (url) return fetch(`${url.replace(/\/$/, '')}${path}`, { ...init, headers, signal: AbortSignal.timeout(60_000) });
    const stub = env.VERIFIER!.get(env.VERIFIER!.idFromName(env.BOUNDARY_ID));
    return stub.fetch(new Request(`http://verifier${path}`, { ...init, headers }));
  };
  return {
    placement: url ? 'url' : 'container',
    async verify(body) {
      const r = await send('/verify', { method: 'POST', body: JSON.stringify(body) });
      if (r.status !== 200) throw new Error(`verifier answered ${r.status}`);
      return (await r.json()) as ReturnType<VerifierClient['verify']> extends Promise<infer T> ? T : never;
    },
    async health() { try { const r = await send('/health'); return { ok: r.ok, status: r.status, body: await r.json().catch(() => null) }; } catch (e) { return { ok: false, status: 0, body: { error: e instanceof Error ? e.message : String(e) } }; } },
  };
}

/** The chain table the verifier reads with: every town's endpoint NAME (the URL is a secret the Container holds), its
 *  validator and attestation registry; plus neutral ground for the issuer rows. */
export function verifierChains(fed: { registry: { chainId: number; address: string; rpcEnv?: string }; towns?: Array<{ chainId: number; rpcEnv?: string; universalSignatureValidator?: string; attestationRegistry?: string }> }, issuers: RegisterIssuer[]) {
  // Callers pass the issuers THIS DOOR TRUSTS, never the whole register (audit P10-federation-10). A chain's endpoint is the one its
  // row declares; only neutral ground's own chain may read through FEDERATION_RPC_URL — a chain with no declared endpoint is left
  // out of the table, and the verifier refuses it, rather than reading it through some other chain's endpoint (ADR-0013).
  const neutral = fed.registry.chainId;
  // Every row is read first; only then is neutral ground's FEDERATION_RPC_URL installed, for a chain no row declared an endpoint
  // for — so the order of the rows never turns an omitted endpoint into a conflict with the one that is declared.
  const declared: Record<string, string> = {};
  const sets: Record<string, { universalSignatureValidator?: string; attestationRegistry?: string }> = {};
  const declare = (chainId: number, rpcEnv: string | undefined, v?: string, a?: string) => {
    const key = String(chainId);
    // One chain, one endpoint: a declared endpoint that differs from an earlier declaration fails closed.
    if (rpcEnv && declared[key] && declared[key] !== rpcEnv) throw new Error(`eip155:${chainId} is declared with two different endpoints in the register`);
    if (rpcEnv) declared[key] = rpcEnv;
    const c = sets[key];
    // One chain, one contract set: two declarations that disagree are a configuration error, not a last-row-wins.
    if (c && ((v && c.universalSignatureValidator && c.universalSignatureValidator.toLowerCase() !== v.toLowerCase()) || (a && c.attestationRegistry && c.attestationRegistry.toLowerCase() !== a.toLowerCase()))) throw new Error(`eip155:${chainId} is declared with two different contract sets in the register`);
    sets[key] = { ...(c?.universalSignatureValidator || v ? { universalSignatureValidator: c?.universalSignatureValidator ?? v } : {}), ...(c?.attestationRegistry || a ? { attestationRegistry: c?.attestationRegistry ?? a } : {}) };
  };
  for (const t of fed.towns ?? []) declare(t.chainId, t.rpcEnv, t.universalSignatureValidator, t.attestationRegistry);
  for (const i of issuers) declare(i.chainId, i.rpcEnv, i.universalSignatureValidator, i.attestationRegistry);
  const chains: Record<string, { rpcEnv: string; universalSignatureValidator?: string; attestationRegistry?: string }> = {};
  for (const [key, set] of Object.entries(sets)) {
    const rpc = declared[key] ?? (Number(key) === neutral ? 'FEDERATION_RPC_URL' : undefined);
    if (rpc) chains[key] = { rpcEnv: rpc, ...set };
  }
  return { chains, registry: { chainId: fed.registry.chainId, address: fed.registry.address, rpcEnv: fed.registry.rpcEnv ?? 'FEDERATION_RPC_URL' } };
}

/** The evaluator's `verify`: the Node verifier's verdict, then the door's own one-per-audience store — the nullifier's
 *  atomic insert happens HERE, in the ledger DO, because the verifier holds no state and must not. */
export function credentialVerify(deps: {
  /** The whole register's issuers and chain declarations; the chain table and the facets the verifier sees are both cut to the
   *  issuers this door's policy trusts HERE, so no caller can hand the verifier an untrusted row (audit P10-federation-10). */
  client: VerifierClient; issuers: RegisterIssuer[]; fed: Parameters<typeof verifierChains>[0]; policy: DoorCredentialPolicy;
  consume: (namespace: string, id: string, digest: string) => Promise<'CONSUMED' | 'REPLAY' | 'CONFLICT'>;
  /** THE CHALLENGE IS SINGLE-USE, AND SPENT ONLY BY A PROOF THAT VERIFIED (spec 445 / DATA-17). Called once, after the
   *  verifier's verdict is `valid` and before the nullifier is stored: the ledger DO's insert-if-absent is the atomic
   *  step, so of two valid presentations of one challenge exactly one is admitted and the other is `nonce_replayed`.
   *  A junk bundle carrying a visitor's nonce never reaches this call, so it cannot burn her challenge. */
  consumeChallenge: (challenge: { audience: string; nonce: string }) => Promise<'CONSUMED' | 'REPLAY' | 'CONFLICT'>;
}): CredentialPresentationEvaluatorDeps['verify'] {
  return async (presentation, request) => {
    const chains = verifierChains(deps.fed, acceptedIssuers(deps.policy, deps.issuers));
    const v = await deps.client.verify({
      presentation, request,
      // Only the trust set's facets reach the verifier: a facet the door does not accept cannot verify anything here.
      issuers: acceptedIssuers(deps.policy, deps.issuers).flatMap((i) => (i.facets ?? []).filter((f) => f.document).map((f) => ({ id: i.id, chainId: i.chainId, rowSigner: i.rowSigner ?? i.sa, attestation: f.attestation, document: f.document }))),
      chains: chains.chains, registry: chains.registry,
      // `status` is sent AS THE REGISTER STATES IT (spec 445 / DATA-18): `required` → the verifier reads the issuer's row
      // on neutral ground; `none` → the door has declared it checks no status; absent → the verifier refuses
      // (`status_check_unstated`). It used to default to `none` here, which made silence a relaxation.
      policy: { nullifier: deps.policy.nullifier, ...(deps.policy.status ? { status: deps.policy.status } : {}), maxAgeSeconds: deps.policy.maxAgeSeconds ?? 86400 },
    });
    if (!v.valid) return v;
    const { audience, nonce } = request as ProofRequestV1;
    if ((await deps.consumeChallenge({ audience, nonce })) !== 'CONSUMED') return { ...v, valid: false, reason: 'nonce_replayed' };
    if (!v.nullifier) return v;
    // The store is keyed by the window too: a door that changes its rule starts a fresh count under the new rule.
    const window = deps.policy.nullifier?.windowSeconds ?? 365 * 86400;
    const r = await deps.consume(`nullifier:${audience}:w${window}`, String(v.nullifier.value).toLowerCase(), 'presented');
    return r === 'CONSUMED' ? v : { ...v, valid: false, reason: 'nullifier_reused' };
  };
}
