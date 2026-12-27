import { verifyWorkloadToken } from './workload-token';
import { workloadIdentifierFor } from '@agenticprimitives/admission';
// THE RECEIVING DOOR — spec 439 F2 (Ring 0 spec 410 §4.2 step 3, made live).
//
// An agent chartered in estate A arrives in front of estate B. This door is B's reference door in the federation
// (DEPLOYER.md: a production door is the estate's own edge; this one stands in front of ONE estate's A2A door and
// is honest about it). What it does, in order, every time, and the stage order of spec 339 is not changed:
//
//   0. transport evidence — an RFC 9421 HTTP MESSAGE SIGNATURE under the strict profile, on every route but the public ones
//      (`./http-signature.ts`, since 2026-12-04): by a client key the calling agent bound to itself (`ClientKeyBindingV1`,
//      verified on the agent's own chain in `./client-key.ts`), covering the request, its body and every `x-ap-*` header, single
//      use. Evidence of which key made the request, never authority; a request that fails it is refused, never served unsigned.
//   1. application authentication — a principal-signed REQUEST PROOF (spec 339 §13): the presenter's own key
//      signed THIS request (method, authority, path, body digest, audience, replay id, expiry). Verified through
//      UniversalSignatureValidator on the presenter's chain (ERC-1271 / ERC-6492 / ECDSA), replay consumed
//      BEFORE the signature check. An OAuth bearer would carry a request through; it could never say a principal
//      stood behind it (admission's binding position), so this door accepts only the proof.
//   2. canonical resolution — the acting agent IS the proof's signer (CAIP-10, an account, never a name).
//   3. admission — `createAdmissionEngine` with the FOREIGN-ESTATE EVALUATOR: the presentation this request
//      carried is verified against roots READ FROM NEUTRAL GROUND now (never cached; a stale sequence is a refusal),
//      bound to the challenge THIS door issued, about THIS signer — and SIGNED BY ITS SUBJECT for that challenge
//      (Ring 0 spec 445 §3.8: proof of possession, read on the presenting estate's home chain — `./presentation.ts`).
//      The decision is written to a hash-chained ledger and returned by reference.
//      NO EVIDENCE, NO ADMISSION (Ring 0 spec 445 / ING-2): the engine admits only on an AFFIRMATIVE opinion. This
//      door's evaluators judge a foreign presentation and a credential presentation; a visitor who cites neither is
//      authenticated and then REFUSED (`FOREIGN_ESTATE_NOT_PRESENTED` + `NO_AFFIRMATIVE_OPINION`) — it used to be
//      admitted "as nobody-foreign" and forwarded. This door has no evaluator of its own that affirms an anonymous
//      visitor; adding one is a policy decision (SPEC-445-CONSUMER-NOTES.md, second pass, open question 1).
//   4. forward — admitted bytes go to the estate's A2A door with the evidence in headers (`x-ap-foreign-standing`,
//      `x-ap-admission-receipt`). The estate's runtime still runs its own authority per step; this door granted
//      nothing. A refusal is a generic 403 with the receipt reference and the FEDERATION's own reason codes
//      (FOREIGN_ESTATE_*); authentication failures stay generic (their codes are a map of how to forge one).
//
//   GET  /health · POST /federation/challenge { subject } · POST /federation/knock (decide, do not forward)
//   POST /a2a, /api/a2a (decide, forward) · GET /federation/receipts (counts + codes + subject digests, no ids)
//   GET  /federation/receipts/<id> (the full record + its companions — the id is the capability; spec 442 §7.6)
//   GET  /federation/credentials — the door's `predicate` grade (spec 443 W5): its credential policy, the issuers it
//        trusts (from the register), the verifier's health. POST /federation/present { presentation } → a reference the
//        door holds for ten minutes; the knock then carries `x-ap-credential-presentation: <reference>`.
import { createAdmissionEngine, credentialPresentationEvaluator, foreignEstateEvaluator, verifyRequestProof, sha256Of, type AdmissionRequest, type AdmissionDecision, type AgenticRequestProofClaims, type AtomicReplayStore } from '@agenticprimitives/admission';
import { credentialReceiptFacts, originPredicateHeader, type CredentialReceiptFacts, credentialVerify, parsePresentation, parsePresentationRef, predicateDigestOf, presentationRef, proofRequestFor, verifierClient, type DoorCredentialPolicy, type RegisterIssuer, acceptedIssuers, issuerOfKey } from './credential';
import type { PrivatePresentationV1 } from '@agenticprimitives/privacy-credentials';
import { readAnchoredRoots, type AuthorityPresentationV1 } from '@agenticprimitives/estate-projection';
import { acceptBearerV1From, presentationVerifier } from './presentation';
import { createPublicClient, formatUnits, hashMessage, http, keccak256, parseUnits, toHex, type Address, type Hex } from 'viem';
import { proofKeyId, accountAddressOfKeyId, configuredValidator } from './proof-key';
import { verifyAccountSignature } from './account-signature';
import { trqpRoute, type TrqpBinding } from './trqp';
import { issueChallenge, verifyChallengeHeader } from './challenge';
import { verifyDoorSignature, isPublicRoute, nonceStoreOf, CLIENT_KEY_BINDING_HEADER, type DoorSignatureVerdict } from './http-signature';
import { bindingVerifier } from './client-key';

import { parse as parseYaml } from 'yaml';
import { fullRecordUntil, retentionDays } from './receipt-retention.js';
import federationYaml from '../../../federation.yaml';
export { DoorLedgerDO } from './ledger-do';
export { VerifierContainer } from './verifier-container';

interface Env {
  TRQP?: TrqpBinding;
  /** Days a receipt keeps its parties before the ledger collapses it (receipt-retention.ts); default 30. */
  RECEIPT_FULL_RECORD_DAYS?: string;
  WORKLOAD_DIRECTORY?: Fetcher;
  WORKLOAD_ISSUER_URI?: string; WORKLOAD_ISSUER_JWK?: string;
  PUBLIC_ORIGIN: string; BOUNDARY_ID: string; RECEIVING_ESTATE: string; ORIGIN_A2A: string; TARGET_AGENT_ID: string; TARGET_RUNTIME_ID: string;
  CHAIN_ID: string; REGISTRY_ADDRESS: string; UNIVERSAL_SIGNATURE_VALIDATOR: string; MAX_AGE_SECONDS: string; PROFILE_RESOLVER: string;
  FEDERATION_RPC_URL?: string; DOOR_SECRET?: string;
  /** Spec 445 §3.8 changeover allowance: exactly "true" ⇒ a `merkle-membership-v1` (bearer) presentation is admitted,
   *  graded bearer on the receipt and forwarded without a standing header. Absent / anything else ⇒ refused. Default OFF. */
  ACCEPT_BEARER_V1?: string;
  /** The `predicate` grade's verifier (spec 443 W5): the Container binding OR a URL, never both; the secret it is called with. */
  VERIFIER?: DurableObjectNamespace; VERIFIER_URL?: string; VERIFIER_SECRET?: string;
  /** Any other chain's endpoint, under the name the register's town row gives it (`towns[].rpcEnv`, e.g. HOPECHAIN_RPC_URL). */
  [rpcEnv: string]: unknown;
  LEDGER: DurableObjectNamespace;
}

const PROFILE_RESOLVER_ABI = [
  { type: 'function', name: 'getAddressProperty', stateMutability: 'view', inputs: [{ name: 'agent', type: 'address' }, { name: 'predicate', type: 'bytes32' }], outputs: [{ type: 'address' }] },
] as const;
const ATL_PROJECTION_SIGNER = keccak256(toHex('atl:projectionSigner'));
/** Ring 0 estate-projection `ISSUER_ROW_TAG`: the charterHash slot of a credential ISSUER's row (zkID Z3). Such a row is
 *  not an estate's, and a leaf of it is never standing — the door refuses a presentation read against one. */
const ISSUER_ROW_TAG = keccak256(toHex('ap.issuer-projection.v1'));

/** The register, bundled as text. From it the door needs which GOVERNANCE an estate id belongs to (and on which chain
 *  that agent declares its signer), and, per TOWN, how to reach that chain and which validator answers for a signature
 *  there — because a presenter signs on the chain its account lives on, which since 2026-10-15 is not always the
 *  registry's (W4: impact-agent's people live on 34349 while its projection anchors on 34348). */
interface RegisterEstate { wimseTrustDomain?: string; id: string; chainId: number; homeChainId?: number; governance: string | null; profileResolver?: string }
interface RegisterTown { id: string; chainId: number; rpcEnv?: string; universalSignatureValidator?: string; attestationRegistry?: string; profileResolver?: string }
interface PaymentTerms { payee: string; asset: string; amount: string; decimals?: number; symbol?: string; purpose?: string; chainId?: number }
/** `byIssuer` (spec 444): an issuer whose credential earned the admission may name ITS organization's terms — a treasury and an
 *  asset on its own chain. A payment is treasury to treasury on one chain, so an organization on another chain is paid there. */
interface MembershipPayment extends PaymentTerms { ticketTtlSeconds?: number; predicateWindowSeconds?: number; byIssuer?: Record<string, PaymentTerms> }
interface RegisterDoor { estate: string; url: string; credentialProofs?: DoorCredentialPolicy; membershipPayments?: MembershipPayment }
interface Register { estates: RegisterEstate[]; towns: RegisterTown[]; doors: RegisterDoor[]; issuers: RegisterIssuer[]; registry: { chainId: number; address: string; rpcEnv?: string } }
let registerCache: Register | null = null;
function register(): Register {
  if (!registerCache) {
    const raw = parseYaml(federationYaml) as { estates?: RegisterEstate[]; towns?: RegisterTown[]; doors?: RegisterDoor[]; credentials?: { issuers?: RegisterIssuer[] }; registry: Register['registry'] };
    registerCache = { estates: (raw.estates ?? []).filter((e) => !!e.governance), towns: raw.towns ?? [], doors: raw.doors ?? [], issuers: raw.credentials?.issuers ?? [], registry: raw.registry };
  }
  return registerCache;
}
function registerEstates(): RegisterEstate[] { return register().estates; }
/** THE TERMS A TICKET IS FOR, read from the admission receipt this door wrote — never from the client: the issuer whose facet
 *  the predicate was proved under picks its organization's terms when the register gives it some, else the door's own.
 *  Recomputed identically at settlement, so a ticket cannot be redeemed against another issuer's treasury or chain. */
function paymentTermsFor(env: Env, mp: MembershipPayment, receiptBody: unknown): PaymentTerms & { chainId: number; issuer: string | null } {
  const companions = ((receiptBody as { companions?: Array<{ record?: { kind?: string; issuerKeyId?: string } }> } | null)?.companions ?? []);
  const keyId = companions.map((c) => c.record).find((r) => r?.kind === 'door.credential')?.issuerKeyId ?? null;
  const issuer = keyId ? register().issuers.find((i) => (i.facets ?? []).some((f) => f.keyId === keyId))?.id ?? null : null;
  const own = issuer ? mp.byIssuer?.[issuer] : undefined;
  const base: PaymentTerms = { payee: mp.payee, asset: mp.asset, amount: mp.amount, ...(mp.decimals !== undefined ? { decimals: mp.decimals } : {}), ...(mp.symbol ? { symbol: mp.symbol } : {}), ...(mp.purpose ? { purpose: mp.purpose } : {}) };
  const t = { ...base, ...(own ?? {}) };
  return { ...t, chainId: Number(t.chainId ?? env.CHAIN_ID), issuer: own ? issuer : null };
}
const chainOf = (caip10: string): number | null => { const m = caip10.match(/^eip155:(\d+):0x[0-9a-fA-F]{40}$/); return m ? Number(m[1]) : null; };
/** A read client for one chain, with that chain's signature validator: the registry's own for its chain, else the town's
 *  declared endpoint and validator. `null` when this deployment cannot reach that chain — which is an answer (refuse),
 *  never a reason to verify on some other chain (ADR-0013). */
function clientFor(env: Env, chainId: number): { pub: ReturnType<typeof createPublicClient>; validator: Address | null } | null {
  const mk = (rpc: string) => createPublicClient({ chain: { id: chainId, name: `chain-${chainId}`, nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [rpc] } } }, transport: http(rpc) });
  if (chainId === Number(env.CHAIN_ID)) return env.FEDERATION_RPC_URL ? { pub: mk(env.FEDERATION_RPC_URL), validator: configuredValidator(env.UNIVERSAL_SIGNATURE_VALIDATOR) } : null;
  const town = register().towns.find((t) => t.chainId === chainId);
  const rpc = town?.rpcEnv ? String(env[town.rpcEnv] ?? '').trim() : '';
  if (!town || !rpc || !town.universalSignatureValidator) return null;
  return { pub: mk(rpc), validator: town.universalSignatureValidator as Address };
}

/** The register row an estate id belongs to (its governance derives the id), or undefined when the register has none. */
/** The chain a client-key binding is judged on: its read client, its validator, and the profile resolver holding `atl:clientKeys`
 *  there (this door's own for its chain; the town row's for another). Unknown chain ⇒ null ⇒ refused. */
function chainSideFor(env: Env) {
  return (chainId: number) => {
    const c = clientFor(env, chainId);
    if (!c) return null;
    const resolver = chainId === Number(env.CHAIN_ID) ? env.PROFILE_RESOLVER : register().towns.find((t) => t.chainId === chainId)?.profileResolver;
    return { pub: c.pub as never, profileResolver: resolver && /^0x[0-9a-fA-F]{40}$/.test(resolver) ? (resolver as Address) : null };
  };
}

/** The same agent: one chain, one address (case-insensitive), both CAIP-10. */
const sameAgent = (a: string, b: string): boolean => { const x = chainOf(a); const y = chainOf(b); return x !== null && x === y && addressOf(a) === addressOf(b); };

const registerEstateOf = (estateId: string): RegisterEstate | undefined =>
  registerEstates().find((e) => e.governance && estateIdOf(e.chainId, e.governance as Address) === estateId.toLowerCase());

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': 'content-type, content-digest, signature, signature-input, workload-identity-token, x-ap-client-key-binding, x-ap-request-proof, x-ap-authority-presentation, x-ap-credential-presentation, x-ap-challenge, x-ap-admission-receipt', 'access-control-expose-headers': 'x-ap-admission-receipt, x-ap-admission-effect' };
/** This door's credential policy (`doors[].credentialProofs` in the register), keyed by the receiving estate. Absent ⇒ the door has no `predicate` grade. */
const credentialPolicyOf = (env: Env): DoorCredentialPolicy | null => register().doors.find((d) => d.estate === env.RECEIVING_ESTATE)?.credentialProofs ?? null;
const json = (body: unknown, status = 200, extra: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body, null, 2), { status, headers: { ...CORS, ...extra, 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' } });

const b64urlJson = <T>(s: string | null): T | null => {
  if (!s) return null;
  try { return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)))) as T; } catch { return null; }
};
const addressOf = (caip10: string): `0x${string}` | null => (caip10.match(/^eip155:\d+:(0x[0-9a-fA-F]{40})$/)?.[1]?.toLowerCase() as `0x${string}`) ?? null;

/** `EstateProjectionRegistry.estateIdOf`: keccak256("eip155:<chainId>:<governance>") with the address lower-cased (spec 410 §4). */
const estateIdOf = (chainId: number, governance: Address): string => keccak256(toHex(`eip155:${chainId}:${governance.toLowerCase()}`)).toLowerCase();

/** The ledger DO, one per door, as the two ports the admission package asks for. */
function ledger(env: Env) {
  const stub = env.LEDGER.get(env.LEDGER.idFromName(env.BOUNDARY_ID));
  const call = async (path: string, init?: RequestInit) => { const r = await stub.fetch(new Request(`https://ledger${path}`, init)); return { status: r.status, body: await r.json() as Record<string, unknown> }; };
  const replayStore: AtomicReplayStore = {
    async consume(input) {
      const r = await call('/consume', { method: 'POST', body: JSON.stringify(input), headers: { 'content-type': 'application/json' } });
      if (r.status !== 200) throw new Error('replay store unavailable');
      return r.body.result as 'CONSUMED' | 'REPLAY' | 'CONFLICT';
    },
  };
  const audit = {
    async append(record: unknown) {
      const r = await call('/append', { method: 'POST', body: JSON.stringify(record), headers: { 'content-type': 'application/json' } });
      if (r.status !== 200) throw new Error('ledger unavailable');
      return { receiptRef: String(r.body.receiptRef), recordHash: String(r.body.recordHash) };
    },
  };
  return {
    replayStore, audit, receipt: (id: string) => call(`/receipt/${encodeURIComponent(id)}`), recent: () => call('/receipts'),
    issue: (row: { outstandingId: string; outstandingExpiresAt: string; amountPrefix: string; base: string; h: string; space: string; refBase: string; reservationExpiresAt: string }) => call('/issue', { method: 'POST', body: JSON.stringify(row), headers: { 'content-type': 'application/json' } }),
    settle: (row: { txClaim: string; reference: string; txHash: string; expiresAt: string; record: Record<string, unknown> }) => call('/settle', { method: 'POST', body: JSON.stringify(row), headers: { 'content-type': 'application/json' } }),
    present: (ref: string, presentation: PrivatePresentationV1, expiresAt: string) => call('/present', { method: 'POST', body: JSON.stringify({ ref, body: JSON.stringify(presentation), expiresAt }), headers: { 'content-type': 'application/json' } }),
    presentation: async (ref: string): Promise<PrivatePresentationV1 | null> => { const r = await call(`/presentation/${encodeURIComponent(ref)}`); return r.status === 200 ? (JSON.parse(String(r.body.body)) as PrivatePresentationV1) : null; },
  };
}

/** A signature that did not verify: logged with its precise code by the caller, answered with the stage and nothing more — the
 *  codes are a map of how to forge one (spec 339 §26.2). */
const signatureRefused = (): Response => json({ error: 'authentication_failed', stage: 'http-signature', says: 'this door requires an RFC 9421 HTTP message signature under the strict profile, by a client key the calling agent bound (x-ap-client-key-binding)' }, 401);

/** Constant-time equality of two hex MACs. */
function sameMac(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

/** THE TICKET'S EXACT AMOUNT, its reference on the chain (audit H-23). A plain ERC-20 transfer carries no memo, so the
 *  reference rides in the one field every treasury-to-treasury transfer does carry: the amount. The list price less a
 *  per-ticket discriminator below one hundredth of a unit (at most 9,999 lowest units): `1 + (h + k) mod (space - 1)`, where h
 *  is derived from the reference's base under the door's secret (nobody can choose it) and k — the reference's last segment —
 *  is the probe the ledger took to find an amount no open ticket holds. Settlement recomputes it from the reference. Less,
 *  never more, so a standing wire capped at the list price still covers it. `null` when the asset is too coarse to carry a
 *  discriminator: then no ticket is issued. */
async function ticketAmountPlan(secret: string, refBase: string, amount: string, decimals: number): Promise<{ base: bigint; h: bigint; space: bigint } | null> {
  let space = 10n ** BigInt(Math.max(decimals - 2, 0)); if (space > 10_000n) space = 10_000n;
  let base: bigint; try { base = parseUnits(amount, decimals); } catch { return null; }
  if (space < 100n || base <= space) return null;
  return { base, h: BigInt(`0x${(await hmacHex(secret, `pay-ticket-amount|${refBase}`)).slice(0, 16)}`) % (space - 1n), space };
}
async function ticketAmountUnits(secret: string, reference: string, amount: string, decimals: number): Promise<bigint | null> {
  const m = /^(.+)-(\d{1,5})$/.exec(reference); if (!m) return null;
  const plan = await ticketAmountPlan(secret, m[1]!, amount, decimals); if (!plan) return null;
  const k = BigInt(m[2]!); if (k >= plan.space - 1n) return null;
  return plan.base - (1n + ((plan.h + k) % (plan.space - 1n)));
}

async function hmacHex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return [...new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message)))].map((b) => b.toString(16).padStart(2, '0')).join('');
}

interface Knock {
  decision: AdmissionDecision;
  /** What the door can say publicly: the federation's own codes; never the authentication codes. */
  publicReasons: string[];
  /** `grade` (spec 445 §3.8): `standing` — the subject signed this door's challenge; `bearer` — a v1 opening admitted
   *  under ACCEPT_BEARER_V1, which shows that someone holds the opening and not that the presenter is its subject. */
  standing: { estateId: string; set: string; sequence: number; grade: 'standing' | 'bearer' } | null;
  actingAgentId: string;
  presentationRef: string | null;
  /** The `predicate` grade's evidence when a credential was presented and held: never a claim value, never the person. */
  credential: CredentialReceiptFacts | null;
}

/** The whole pipeline for one request. Returns a Response only when the request never reached admission. */
async function admit(req: Request, env: Env, rawBody: Uint8Array, sig: Extract<DoorSignatureVerdict, { ok: true }>): Promise<Knock | Response> {
  if (!env.FEDERATION_RPC_URL || !env.DOOR_SECRET) return json({ error: 'door_unconfigured', detail: 'FEDERATION_RPC_URL and DOOR_SECRET are secrets this deployment lacks' }, 503);
  const url = new URL(req.url);
  const chain = { id: Number(env.CHAIN_ID), name: `chain-${env.CHAIN_ID}`, nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [env.FEDERATION_RPC_URL] } } } as const;
  const pub = createPublicClient({ chain, transport: http(env.FEDERATION_RPC_URL) });
  const L = ledger(env);
  const nowSec = Math.floor(Date.now() / 1000);

  // ── 1. The request proof ─────────────────────────────────────────────────────────────────────
  const proof = b64urlJson<{ claims: AgenticRequestProofClaims; signature: string }>(req.headers.get('x-ap-request-proof'));
  if (!proof?.claims || typeof proof.signature !== 'string') return json({ error: 'authentication_required', hint: 'x-ap-request-proof: base64url({ claims: AgenticRequestProofClaims, signature })' }, 401);
  const signer = addressOf(proof.claims.actingAgentId ?? '');
  if (!signer || addressOf(proof.claims.principalAgentId ?? '') === null) return json({ error: 'authentication_failed' }, 401);
  // THE KEY THAT SIGNED THE REQUEST IS THE ACTING AGENT'S (RFC 9421 strict, `./http-signature.ts`): the client-key binding the
  // signature verified under must name the agent the request proof says is acting — one caller, two signatures that agree.
  if (!sameAgent(sig.subject, proof.claims.actingAgentId)) {
    await L.audit.append({ kind: 'door.authentication', effect: 'DENY', code: 'CLIENT_KEY_SUBJECT_MISMATCH', actingAgentId: proof.claims.actingAgentId, at: new Date().toISOString() }).catch(() => undefined);
    return signatureRefused();
  }
  // THE SIGNATURE IS VERIFIED ON THE SIGNER'S CHAIN — the one its CAIP-10 names, where its account lives — never on the
  // registry's because that is the chain at hand. A chain this door cannot reach is refused and logged as such.
  const signerChain = chainOf(proof.claims.actingAgentId ?? '');
  const signerSide = signerChain === null ? null : clientFor(env, signerChain);
  if (!signerSide || !signerSide.validator) {
    await L.audit.append({ kind: 'door.authentication', effect: 'DENY', code: 'SIGNER_CHAIN_UNREACHABLE', detail: `no endpoint or validator for eip155:${signerChain ?? '?'}`, actingAgentId: proof.claims.actingAgentId, at: new Date().toISOString() }).catch(() => undefined);
    return json({ error: 'authentication_failed' }, 401);
  }
  const verified = await verifyRequestProof({
    claims: proof.claims, signature: proof.signature,
    observed: { method: req.method, authority: url.host, pathAndQuery: url.pathname + url.search, rawBody },
    expectedAudience: env.PUBLIC_ORIGIN,
    // The principal's own key signed the proof digest (EIP-191 over the digest string); the signer is classified first —
    // a designator by ECDSA only, any other account through the universal validator (`verifyAccountSignature`).
    verifySignature: ({ keyId, digest, signature }) => verifyAccountSignature({ pub: signerSide.pub, validator: signerSide.validator as Address }, { account: (accountAddressOfKeyId(keyId) ?? keyId) as Address, hash: hashMessage(digest), signature: signature as Hex }),
    keyId: proofKeyId(proof.claims),
    replayStore: L.replayStore, replayNamespace: env.BOUNDARY_ID,
  });
  if (!verified.ok) {
    // Logged with its precise code; answered generically (spec 339 §26.2).
    await L.audit.append({ kind: 'door.authentication', effect: 'DENY', code: verified.code, detail: verified.detail, actingAgentId: proof.claims.actingAgentId, at: new Date().toISOString() }).catch(() => undefined);
    return json({ error: 'authentication_failed' }, 401);
  }

  // ── 2. The presentation this request carried, held by the door under a reference it derives itself ──
  const pres = b64urlJson<AuthorityPresentationV1>(req.headers.get('x-ap-authority-presentation'));
  const presRef = pres ? `estate:${String(pres.estateId).toLowerCase()}:presentation:${(await sha256Of(JSON.stringify(pres))).slice(7, 39)}` : null;
  const challengeHeader = req.headers.get('x-ap-challenge');
  // ── 2b. The CREDENTIAL presentation (spec 443 W5, the `predicate` grade): held under a reference the door derives; the proof
  // request is THE DOOR'S (its policy + its challenge); the verifier is the Node service beside this Worker. A malformed
  // header is refused here, in words; a door with no credential policy ignores the header and says so in the reasons.
  const credHeader = parsePresentationRef(req.headers.get('x-ap-credential-presentation'));
  if (credHeader && 'malformed' in credHeader) return json({ error: 'credential_presentation_malformed', hint: 'x-ap-credential-presentation: the reference POST /federation/present answered with (credential:<issuerKeyId>:presentation:<digest>)' }, 400);
  const credPolicy = credentialPolicyOf(env);
  const credRef = credHeader?.ref ?? null;
  // The bytes the door HOLDS under that reference (POSTed ahead of the knock, minutes of life) — or nothing, which the
  // evaluator refuses as CREDENTIAL_PRESENTATION_MISSING. Never fetched from the presenter.
  // THE TRUST SET, before any byte of proof is read: a presentation under a facet this door does not accept is refused in
  // words, with the issuers it does accept — never verified and never admitted as 'nobody'.
  if (credHeader && credPolicy && !issuerOfKey(acceptedIssuers(credPolicy, register().issuers), credHeader.issuerKeyId)) {
    await L.audit.append({ kind: 'door.credential', effect: 'DENY', code: 'CREDENTIAL_ISSUER_NOT_ACCEPTED', issuerKeyId: credHeader.issuerKeyId, actingAgentId: proof.claims.actingAgentId, at: new Date().toISOString() }).catch(() => undefined);
    return json({ error: 'credential_issuer_not_accepted', issuerKeyId: credHeader.issuerKeyId, accepts: credPolicy.issuers ?? [], says: 'this door accepts credentials under the listed issuers only; the presentation names another facet' }, 403);
  }
  const held = credRef ? await L.presentation(credRef) : null;
  const cred = credHeader && held ? { issuerKeyId: credHeader.issuerKeyId, presentation: held } : null;

  // ── 3. Admission ──────────────────────────────────────────────────────────────────────────────
  // The challenge is verified once, here, against the SIGNER (the subject a presentation must be about).
  const challenge = await verifyChallengeHeader(env.DOOR_SECRET, challengeHeader, signer, env.PUBLIC_ORIGIN, () => nowSec);
  let rootsReadFromIssuerRow = false;
  // The credential's proof request: this door's policy under the challenge it issued to THIS signer. A credential
  // knock with no valid challenge has no request to be verified against — it resolves to nothing and is refused as
  // missing, which is the evaluator's word for "the door holds no request for this reference".
  const credRequest = credRef && credPolicy && challenge.ok ? proofRequestFor(credPolicy, env.PUBLIC_ORIGIN, { nonce: challenge.nonce, audience: challenge.audience }, register().issuers) : null;
  // The challenge nonce is single-use for a credential proof (1/OPENAC §Challenge Freshness) — and it is spent ONLY by
  // a proof that verified (spec 445 / DATA-17): `credentialVerify` consumes it in the ledger DO after the verifier's
  // verdict and before the nullifier is stored. Consuming it here, before the verifier was asked, let anyone who saw a
  // visitor's nonce burn her challenge with a junk bundle. The DO's insert-if-absent keeps a second VALID proof under
  // the same nonce a replay (`CREDENTIAL_NONCE_REPLAYED`).
  const consumeChallenge = async (c: { audience: string; nonce: string }) => {
    const used = await L.replayStore.consume({ namespace: `credential-challenge:${c.audience}`, replayId: c.nonce, digest: credRef!, expiresAt: new Date((nowSec + 600) * 1000).toISOString() });
    if (used !== 'CONSUMED') await L.audit.append({ kind: 'door.credential', effect: 'DENY', code: 'CHALLENGE_REPLAYED', actingAgentId: proof.claims.actingAgentId, at: new Date().toISOString() }).catch(() => undefined);
    return used;
  };
  const verifier = credRequest ? verifierClient(env) : null;
  const credEvaluator = credRequest && verifier && !('error' in verifier)
    ? credentialPresentationEvaluator({
      resolve: async (ref) => (ref === credRef && cred ? { presentation: cred.presentation, request: credRequest } : null),
      verify: credentialVerify({ client: verifier, issuers: register().issuers, fed: register(), policy: credPolicy!, consumeChallenge, consume: async (namespace, id, digest) => L.replayStore.consume({ namespace, replayId: id, digest, expiresAt: new Date((nowSec + (credPolicy!.nullifier?.windowSeconds ?? 365 * 86400)) * 1000).toISOString() }) }),
      predicateDigestOf,
      ...(credPolicy!.nullifier ? { nullifier: credPolicy!.nullifier } : {}),
      now: () => nowSec,
    })
    : null;
  if (credRequest && verifier && 'error' in verifier) await L.audit.append({ kind: 'door.credential', effect: 'DENY', code: 'VERIFIER_UNCONFIGURED', detail: verifier.error, at: new Date().toISOString() }).catch(() => undefined);
  const engine = createAdmissionEngine({
    // Spec 445 / ING-2: the engine itself now refuses evidence addressed elsewhere. Request proofs at this door are
    // signed for its PUBLIC ORIGIN (`verifyRequestProof({ expectedAudience: env.PUBLIC_ORIGIN })` above, and the
    // challenge's audience), not for the boundary id — so the origin is the accepted audience, and only the origin.
    acceptedAudiences: [env.PUBLIC_ORIGIN],
    boundaryId: env.BOUNDARY_ID, audit: L.audit, sign: async (digest) => `hmac-sha256:${await hmacHex(env.DOOR_SECRET!, digest)}`, grantTtlSeconds: 300,
    evaluators: [...(credEvaluator ? [credEvaluator] : []), foreignEstateEvaluator({
      resolvePresentation: async (ref) => (pres && ref === presRef ? pres : null),
      // Spec 445 / generation 4 / B2 (REG-2): the registry keeps a row per (estateId, signer) and no longer says which is the
      // estate's. The row read is the estate's DECLARED signer's — its `atl:projectionSigner` record, read on the chain its
      // projection anchors on (`row.chainId`) — never one the presentation names. An estate the register does not know, or
      // a chain this door cannot reach, has no declaration to read: null is refused by name, a throw is INDETERMINATE.
      declaredSigner: async (estateId) => {
        const row = registerEstateOf(estateId);
        if (!row || !row.governance) return null;
        const estateSide = clientFor(env, row.chainId);
        if (!estateSide) throw new Error(`no endpoint for eip155:${row.chainId}`);
        const declared = (await estateSide.pub.readContract({ address: (row.profileResolver ?? env.PROFILE_RESOLVER) as Address, abi: PROFILE_RESOLVER_ABI, functionName: 'getAddressProperty', args: [row.governance as Address, ATL_PROJECTION_SIGNER] })) as Address;
        return /^0x0{40}$/i.test(declared) ? null : (declared.toLowerCase() as Address);
      },
      readRoots: async (estateId, signer) => {
        const read = await readAnchoredRoots((call) => pub.readContract(call as never), { registry: env.REGISTRY_ADDRESS as Address, estateId, declaredSigner: signer });
        if (read.status === 'unanchored') return null;
        const zero = `0x${'00'.repeat(32)}` as Hex;
        if (read.status === 'retired') return { estateId, signer: read.signer, sequence: 1, liveGrantRoot: zero, membershipRoot: zero, anchoredAt: 1, retired: true };
        const r = read.roots;
        // An issuer's row shares the registry and the id function with the estates'. Its liveGrantRoot slot holds a
        // credential root, so a credential leaf would verify as a "live grant" of a row that is not an estate. Read as
        // never anchored, and refused below by name.
        if (r.charterHash.toLowerCase() === ISSUER_ROW_TAG.toLowerCase()) { rootsReadFromIssuerRow = true; return null; }
        return { estateId, signer: r.signer, liveGrantRoot: r.liveGrantRoot, membershipRoot: r.membershipRoot, sequence: r.sequence, anchoredAt: r.anchoredAt };
      },
      // Spec 445 §3.8: the subject's signature over THIS challenge, read on the presenting estate's declared home chain
      // (the register's `homeChainId ?? chainId` for the estate the presentation names) — never this door's chain by
      // default. An estate the register does not know, or a chain this door cannot reach, is a refusal by name.
      verify: presentationVerifier({
        homeChainOf: (id) => { const row = registerEstateOf(id); return row ? (row.homeChainId ?? row.chainId) : null; },
        // A chain with no configured validator cannot verify a signature: refused by name, never guessed.
        clientFor: (chainId) => { const c = clientFor(env, chainId); return c && c.validator ? { pub: c.pub, validator: c.validator } : null; },
        acceptBearerV1: acceptBearerV1From(env.ACCEPT_BEARER_V1),
      }),
      challengeFor: () => (challenge.ok ? { nonce: challenge.nonce, audience: challenge.audience } : null),
      maxAgeSeconds: Number(env.MAX_AGE_SECONDS) || 86400,
      now: () => nowSec,
    })],
  });
  const at = new Date(nowSec * 1000).toISOString();
  const request: AdmissionRequest = {
    schemaVersion: '1', requestId: crypto.randomUUID(), receivedAt: at, boundaryId: env.BOUNDARY_ID,
    targetAgentId: env.TARGET_AGENT_ID, targetRuntimeId: env.TARGET_RUNTIME_ID,
    actor: { principalAgentId: proof.claims.principalAgentId, actingAgentId: proof.claims.actingAgentId, runtimeId: proof.claims.runtimeId, authenticationMethods: ['AGENTIC_REQUEST_PROOF'], resolvedAt: at, cacheUntil: at, evidenceRefs: [verified.proofDigest] },
    // The verified RFC 9421 signature, as TRANSPORT EVIDENCE only (Ring 0 spec 442 §6): read by no authentication or authority stage.
    transport: { protocol: 'HTTPS', mtls: false, assurance: 'HTTPS' },
    authentication: { optionalTransportEvidence: { transportAssurance: 'HTTPS', mtls: false, httpSignature: sig.evidence, validation: { httpSignatureValid: true } }, requestProof: { keyId: proofKeyId(proof.claims), proofDigest: verified.proofDigest, replayId: proof.claims.replayId, issuedAt: new Date(proof.claims.issuedAt * 1000).toISOString(), expiresAt: new Date(proof.claims.expiresAt * 1000).toISOString(), claims: proof.claims } },
    a2a: { protocolVersion: proof.claims.a2a.protocolVersion, protocolBinding: proof.claims.a2a.protocolBinding, operation: proof.claims.a2a.operation, ...(proof.claims.a2a.requestedCapabilityId ? { requestedCapabilityId: proof.claims.a2a.requestedCapabilityId } : {}) },
    // A credential reference rides in entitlementRefs (Ring 0 Z3's carrier). A credential presented at a door with no
    // policy, or no verifier, is cited and then refused as MISSING/UNAVAILABLE by the stages — never silently dropped.
    relationshipRefs: [], delegationRefs: presRef ? [presRef] : [], entitlementRefs: credRef ? [credRef] : [],
    situation: { timestamp: at, environment: 'prod' },
  };
  let decision = await engine.evaluate(request);
  if (rootsReadFromIssuerRow) decision = { ...decision, effect: 'DENY', reasonCodes: [...decision.reasonCodes, 'FOREIGN_ESTATE_ROW_IS_AN_ISSUER_ROW'] };
  // ── 3b. F2.5 — closed by construction since generation 4. The evaluator reads only the row of the signer the estate
  // DECLARED on its own chain (`declaredSigner` above), so an admission on a presentation already means "the estate's
  // declared signer anchored these roots"; a stranger's row for the same id is never read, an undeclared estate is
  // refused (`FOREIGN_ESTATE_SIGNER_UNDECLARED`), a retired signer is refused (`FOREIGN_ESTATE_SIGNER_RETIRED`). The code
  // below only says so on the receipt.
  if (pres && (decision.effect === 'ADMIT' || decision.effect === 'ADMIT_CONSTRAINED')) decision = { ...decision, reasonCodes: [...decision.reasonCodes, 'FOREIGN_ESTATE_SIGNER_DECLARED'] };
  // A credential cited where the door holds no evaluator for it: refused, with the reason the door can say.
  if (credRef && !credEvaluator) decision = { ...decision, effect: 'DENY', reasonCodes: [...decision.reasonCodes, !credPolicy ? 'CREDENTIAL_NOT_ACCEPTED_HERE' : !challenge.ok ? 'CREDENTIAL_CHALLENGE_INVALID' : 'CREDENTIAL_VERIFIER_UNAVAILABLE'] };
  const publicReasons = decision.reasonCodes.filter((c) => c.startsWith('FOREIGN_ESTATE_') || c.startsWith('CREDENTIAL_') || c === 'AUDIT_SINK_UNAVAILABLE' || c === 'POLICY_DEPENDENCY_UNAVAILABLE' || c === 'NO_AFFIRMATIVE_OPINION');
  const credContribution = decision.contributions.find((c) => c.contributorId === 'binding-credential-presentation');
  const credEvidence = credContribution?.evidenceRefs ?? [];
  const credential: Knock['credential'] = credRef && credContribution?.effect === 'ALLOW' && credContribution.reasonCodes.includes('CREDENTIAL_PREDICATE_HELD')
    ? credentialReceiptFacts(credRef, credHeader!.issuerKeyId, credEvidence, verifier && !('error' in verifier) ? `node:${verifier.placement}` : null)
    : null;
  const live = decision.contributions.find((c) => c.contributorId === 'foreign-estate-presentation');
  const standing = pres && (decision.effect === 'ADMIT' || decision.effect === 'ADMIT_CONSTRAINED') && live?.reasonCodes.some((c) => c === 'FOREIGN_ESTATE_LIVE_GRANT' || c === 'FOREIGN_ESTATE_MEMBER')
    ? { estateId: String(pres.estateId).toLowerCase(), set: pres.set, sequence: pres.sequence, grade: live.reasonCodes.includes('FOREIGN_ESTATE_BEARER_GRADE') ? 'bearer' as const : 'standing' as const } : null;
  // The predicate held, as a record of its own beside the minimized decision: the facet, the program, the nullifier grade,
  // the status sequence, where it was verified — what an auditor asks of a `predicate` admission. No claim, no person.
  if (credential) await L.audit.append({ kind: 'door.credential', decisionId: decision.decisionId, actingAgentId: proof.claims.actingAgentId, ...credential, at: new Date().toISOString() }).catch(() => undefined);
  return { decision, publicReasons, standing, actingAgentId: proof.claims.actingAgentId, presentationRef: presRef, credential };
}

/** HMAC-SHA256 under the door's secret, first 16 bytes hex: stable per visitor at THIS door, meaningless anywhere else. */
async function subjectDigest(env: Env, actingAgentId: string): Promise<string | null> {
  if (!env.DOOR_SECRET || !actingAgentId) return null;
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.DOOR_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`subject:${actingAgentId.toLowerCase()}`)));
  return [...mac.slice(0, 16)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

const PUBLIC_CODE = /^(FOREIGN_ESTATE_|CREDENTIAL_|NO_AFFIRMATIVE_OPINION$)/;

/** The public list: counts · codes · recent rows with a subject digest. What a stranger may learn from a door's ledger. */
async function minimizeReceipts(env: Env, rows: Array<{ record?: Record<string, unknown>; at?: string }>) {
  const byCode: Record<string, number> = {};
  const counts = { records: rows.length, decisions: 0, admitted: 0, refused: 0, authentication: 0, credential: 0 };
  const recent: Array<{ at: string | null; kind: string; effect: string | null; reasonCodes: string[]; subjectDigest: string | null }> = [];
  for (const r of rows) {
    const rec = r.record ?? {};
    const kind = String(rec.kind ?? 'unknown');
    const effect = typeof rec.effect === 'string' ? rec.effect : null;
    const codes = (Array.isArray(rec.reasonCodes) ? (rec.reasonCodes as unknown[]).map(String) : []).filter((c) => PUBLIC_CODE.test(c));
    if (kind === 'admission.decision') { counts.decisions++; if (effect && /^ADMIT/.test(effect)) counts.admitted++; else counts.refused++; for (const c of codes) byCode[c] = (byCode[c] ?? 0) + 1; }
    else if (kind === 'door.authentication') counts.authentication++;
    else if (kind === 'door.credential') counts.credential++;
    recent.push({ at: r.at ?? null, kind, effect, reasonCodes: codes, subjectDigest: await subjectDigest(env, String(rec.actingAgentId ?? '')) });
  }
  return { boundaryId: env.BOUNDARY_ID, window: 50, counts, byCode, recent, says: 'counts and decision codes; a subject digest tells the same visitor from another and names nobody; the full receipt is read by its id, which only the presenter and the receiving estate hold' };
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const p = url.pathname.replace(/\/+$/, '') || '/';

    // ── RFC 9421, STRICT, ON EVERY ROUTE BUT THE PUBLIC ONES (`./http-signature.ts` lists them and why). One mechanism: a
    // request that is unsigned or fails is refused here, in words, and never reaches a route by another path (ADR-0013). The
    // verified signature is evidence of which client key made the request — the routes below still decide everything.
    let sig: Extract<DoorSignatureVerdict, { ok: true }> | null = null;
    if (!isPublicRoute(req.method, p)) {
      if (!env.FEDERATION_RPC_URL || !env.DOOR_SECRET) return json({ error: 'door_unconfigured', detail: 'FEDERATION_RPC_URL and DOOR_SECRET are secrets this deployment lacks' }, 503);
      const body = new Uint8Array(await req.arrayBuffer());
      const L = ledger(env);
      const v = await verifyDoorSignature({ req, rawBody: body, expectSubject: null, verifyBinding: bindingVerifier(chainSideFor(env)), nonces: nonceStoreOf((i) => L.replayStore.consume(i)), now: Math.floor(Date.now() / 1000) });
      if (!v.ok) {
        await L.audit.append({ kind: 'door.authentication', effect: 'DENY', code: v.code, ...(v.detail ? { detail: v.detail } : {}), stage: 'http-signature', at: new Date().toISOString() }).catch(() => undefined);
        if (v.code === 'HTTP_SIGNATURE_ABSENT' || v.code === 'CLIENT_KEY_BINDING_ABSENT') {
          return json({ error: 'authentication_required', stage: 'http-signature', hint: `sign the request with RFC 9421 (Signature-Input + Signature: @method @authority @path [@query] content-digest and every x-ap-* header; created, expires ≤ 60 s after, nonce, keyid = the key's RFC 7638 thumbprint) under a ClientKeyBindingV1 your agent signed, sent as ${CLIENT_KEY_BINDING_HEADER}: base64url({ binding, jwk })` }, 401);
        }
        return signatureRefused();
      }
      sig = v;
      req = new Request(req.url, { method: req.method, headers: req.headers, body: body.length ? body : null });
    }

    const estate = registerEstates().find(row => row.id === env.RECEIVING_ESTATE);
    const wit = req.headers.get('workload-identity-token');
    const verifyOnly = req.method === 'POST' && p === '/federation/workload/verify';
    if (verifyOnly || (wit !== null && sig)) {
      if (verifyOnly && wit === null) {
        if (!sig?.workloadBinding || !estate?.wimseTrustDomain || !env.WORKLOAD_DIRECTORY)
          return json({ error: 'workload_directory_unconfigured' }, 503);
        const binding = sig.workloadBinding;
        if (binding.chainId !== (estate.homeChainId ?? estate.chainId)) return signatureRefused();
        const subject = workloadIdentifierFor(sig.subject, estate.wimseTrustDomain).value;
        // Chain ID alone cannot distinguish estates sharing a chain. Read only the public roster,
        // without sending the presenter's identifier to the directory.
        try {
          const r = await env.WORKLOAD_DIRECTORY.fetch('https://runtime/workload-identities/published', { redirect: 'manual', signal: AbortSignal.timeout(12000) });
          if (!r.ok) throw new Error('directory unavailable');
          const roster = await r.json<{ trustDomain: string; estate: string; identities: { agentId: string; identifier: string }[] }>();
          if (roster.estate !== estate.id || roster.trustDomain !== estate.wimseTrustDomain || !Array.isArray(roster.identities))
            throw new Error('directory scope mismatch');
          if (!roster.identities.some(row => row.agentId === sig.subject.toLowerCase() && row.identifier === subject)) return signatureRefused();
        } catch { return json({ error: 'workload_directory_unavailable' }, 503); }
        return json({ transport: { subject, mechanism: 'erc1271-client-key-rfc9421', holderKeyThumbprint: binding.binding.jwkThumbprint,
          custodyEpoch: binding.binding.custodyEpoch, requestExpiresAt: sig.evidence.expires, bindingExpiresAt: binding.binding.notAfter } },
          200, { 'cache-control': 'private, no-store' });
      }
      if (!estate?.wimseTrustDomain || !env.WORKLOAD_ISSUER_URI || !env.WORKLOAD_ISSUER_JWK)
        return json({ error: 'workload_issuer_unconfigured' }, 503);
      if (!sig) return signatureRefused();
      const evidence = await verifyWorkloadToken(wit, { issuer: env.WORKLOAD_ISSUER_URI, audience: env.PUBLIC_ORIGIN, publicKey: env.WORKLOAD_ISSUER_JWK,
        trustDomain: estate.wimseTrustDomain, chainId: estate.homeChainId ?? estate.chainId }, sig);
      if (!evidence) return json({ error: 'workload_identity_unverified' }, 401);
      if (verifyOnly) return json({ transport: evidence });
    }
    if (req.method === 'POST' && p === '/trqp/authorization') return trqpRoute(req,'authorization',env.TRQP);
    if (req.method === 'POST' && p === '/trqp/recognition') return trqpRoute(req,'recognition',env.TRQP);
    if (req.method === 'GET' && (p === '/' || p === '/health')) {
      const account = estate?.governance && `eip155:${estate.chainId}:${estate.governance.toLowerCase()}`;
      const identity = account && estate?.wimseTrustDomain ? { agentId: account,
        identifier: workloadIdentifierFor(account, estate.wimseTrustDomain).value } : null;
      return json({ ok: true, service: 'ap-federation-door', ...(identity ? { estateIdentity: identity } : {}), boundaryId: env.BOUNDARY_ID, receivingEstate: env.RECEIVING_ESTATE, origin: env.ORIGIN_A2A, registry: env.REGISTRY_ADDRESS, chainId: Number(env.CHAIN_ID), configured: !!(env.FEDERATION_RPC_URL && env.DOOR_SECRET), presentations: { suite: 'merkle-membership-v2', subjectSignature: 'required', acceptsBearerV1: acceptBearerV1From(env.ACCEPT_BEARER_V1) }, says: 'it admits on evidence read from neutral ground; it never decides what the agent may do' });
    }
    if (p === '/federation/challenge') {
      // THE SUBJECT NEVER RIDES IN A URL (spec 442 §7.6, finding P4): a query string lands in logs, referers and caches —
      // the placement ban of spec 338 §4. The subject comes in the body; a GET is refused with the reason, never served.
      if (req.method !== 'POST') return json({ error: 'method_not_allowed', hint: 'POST /federation/challenge { "subject": "0x…" } — the account the presentation will be about (the proof signer); a subject is never put in a URL' }, 405, { allow: 'POST' });
      let body: { subject?: unknown } = {};
      try { body = (await req.json()) as { subject?: unknown }; } catch { return json({ error: 'not_json', hint: '{ "subject": "0x…" }' }, 400); }
      const subject = String(body.subject ?? '').toLowerCase();
      if (!/^0x[0-9a-f]{40}$/.test(subject)) return json({ error: 'subject_required', hint: '{ "subject": "0x…" } — the account the presentation will be about (the proof signer)' }, 400);
      if (!env.DOOR_SECRET) return json({ error: 'door_unconfigured' }, 503);
      const c = await issueChallenge(env.DOOR_SECRET, subject as `0x${string}`, env.PUBLIC_ORIGIN);
      // The subject is not echoed: the presenter knows whom it asked for.
      return json({ nonce: c.nonce, audience: c.audience, expiresAt: c.expiresAt, ticket: c.ticket, header: `${c.nonce}.${c.expiresAt}.${c.ticket}`, present: `projector present --estate <yours> --digest 0x… --audience ${env.PUBLIC_ORIGIN} --nonce ${c.nonce}`, sign: 'the subject then signs the presentation for this challenge (EIP-712 AgenticAuthorityPresentation v2, chainId = its estate\'s home chain) and attaches subjectSignature; an unsigned presentation is refused' });
    }
    if (req.method === 'GET' && p === '/federation/credentials') {
      // THE `predicate` GRADE, declared: what this door asks a credential to prove, which issuer facets it trusts (from
      // the register, attested on their chains), where the proof is verified and whether that verifier answers now.
      const policy = credentialPolicyOf(env);
      const v = policy ? verifierClient(env) : null;
      const health = v && !('error' in v) ? await v.health() : null;
      return json({
        boundaryId: env.BOUNDARY_ID, receivingEstate: env.RECEIVING_ESTATE, audience: env.PUBLIC_ORIGIN,
        accepts: !!policy, policy,
        predicateDigest: policy ? predicateDigestOf(proofRequestFor(policy, env.PUBLIC_ORIGIN, { nonce: '0x00', audience: env.PUBLIC_ORIGIN }, register().issuers)) : null,
        // Spec 445 / DATA-7: the credential type(s) this door asks for, as the register states them. `null` means the
        // register states none, and then every credential presentation here is refused (`credential_type_unstated`).
        credentialTypes: policy?.credentialTypes?.length ? policy.credentialTypes : null,
        acceptedIssuers: policy?.issuers ?? [],
        receipts: { fullRecordDays: retentionDays(env.RECEIPT_FULL_RECORD_DAYS), says: 'a receipt keeps its parties for this many days, then collapses to kind · effect · codes · decision; its hash in the chain never changes' },
        issuers: acceptedIssuers(policy, register().issuers).map((i) => ({ id: i.id, estate: i.estate, sa: i.sa, chainId: i.chainId, facets: (i.facets ?? []).map((f) => ({ keyId: f.keyId, attestation: f.attestation ?? null, thumbprint: f.document?.facet ? (f.document.facet as { publicKeyJwk?: { kid?: string } }).publicKeyJwk?.kid ?? null : null })) })),
        'verifier': v ? ('error' in v ? { configured: false, error: v.error } : { configured: true, placement: `node:${v.placement}`, ...health }) : { configured: false, error: 'this door has no credential policy' },
        challenge: `POST /federation/challenge { subject: <the pairwise account> }; POST /federation/present { presentation } → ref; then knock with x-ap-request-proof (signed by it), x-ap-challenge and x-ap-credential-presentation: <ref>`,
        says: 'A predicate held is evidence about a credential, never a claim about a person and never authority: the estate\'s own mandate still governs every act.',
      }, 200, { 'cache-control': 'public, max-age=30' });
    }
    if (req.method === 'POST' && p === '/federation/present') {
      // THE PRESENTATION, AHEAD OF THE KNOCK. Held under the reference the door derives, for ten minutes; the knock cites
      // it in a header the edge will carry. Nothing is verified here — a presentation nobody knocks with expires unread.
      const raw = await req.text();
      if (raw.length > 1_000_000) return json({ error: 'too_large' }, 413);
      let o: unknown; try { o = JSON.parse(raw); } catch { return json({ error: 'not_json' }, 400); }
      const parsed = parsePresentation(o);
      if (!parsed.ok) return json({ error: 'credential_presentation_malformed', hint: parsed.code === 'suite' ? 'this door verifies openac-sd-jwt-p256 only' : '{ presentation: PrivatePresentationV1 } with an openac payload naming issuerKeyId' }, 400);
      const policyNow = credentialPolicyOf(env);
      if (!policyNow) return json({ error: 'no_credential_policy', says: 'this door asks no credential' }, 404);
      if (!issuerOfKey(acceptedIssuers(policyNow, register().issuers), parsed.issuerKeyId)) return json({ error: 'credential_issuer_not_accepted', issuerKeyId: parsed.issuerKeyId, accepts: policyNow.issuers ?? [], says: 'this door accepts credentials under the listed issuers only; nothing is held for another facet' }, 403);
      const ref = await presentationRef(parsed.issuerKeyId, parsed.presentation);
      const expiresAt = new Date(Date.now() + 600_000).toISOString();
      const r = await ledger(env).present(ref, parsed.presentation, expiresAt);
      if (r.status !== 200) return json({ error: 'ledger_unavailable' }, 503);
      return json({ ref, expiresAt, knock: `x-ap-credential-presentation: ${ref}`, says: 'held, not verified: the knock that cites it is where the proof is checked' });
    }
    // ── A MEMBER-GATED PAYMENT (zkID Z5 + the value rail): the organization's door hands out a payment TICKET only to a visitor
    // who proved, in zero knowledge at THIS door, the predicates the door asks (over 18 AND a member — `CREDENTIAL_PREDICATE_HELD`
    // on an ADMIT the ledger holds). The ticket names the organization's treasury, the asset and the amount; the visitor's own
    // agent pays from her own treasury under her own mandate (nothing here spends anything); then `settled` lets the door read
    // the transfer on the chain and record the acceptance BESIDE the predicate admission. Accepting money needs no authority
    // (pay-outward's rule); what the ticket does is make the organization's REQUIREMENT — membership, age — the condition of the
    // reference it will honour, and the receipt ties the two. The receipt id of the admission is the capability (443 W0).
    if (req.method === 'POST' && p === '/federation/pay-ticket') {
      const mp = register().doors.find((d) => d.url === env.PUBLIC_ORIGIN)?.membershipPayments;
      if (!mp) return json({ error: 'no_membership_payments', says: 'this door sells nothing to members' }, 404);
      if (!env.DOOR_SECRET) return json({ error: 'door_unconfigured' }, 503);
      const receiptId = req.headers.get('x-ap-admission-receipt') ?? '';
      if (!/^rcpt-[A-Za-z0-9-]+$/.test(receiptId)) return json({ error: 'admission_receipt_required', hint: 'x-ap-admission-receipt: the id of the ADMIT this door issued you on your predicate — the knock\'s response carries it' }, 400);
      const r = await ledger(env).receipt(receiptId);
      const rec = (r.body as { record?: { kind?: string; effect?: string; reasonCodes?: string[]; actingAgentId?: string; boundaryId?: string; at?: string }; at?: string } | null)?.record;
      if (r.status !== 200 || !rec || rec.kind !== 'admission.decision') return json({ error: 'admission_receipt_unknown' }, 403);
      // The ticket goes to the agent that was admitted, and to no one else holding its receipt id: the signing key's binding names it.
      if (!sameAgent(sig!.subject, String(rec.actingAgentId ?? ''))) {
        await ledger(env).audit.append({ kind: 'door.authentication', effect: 'DENY', code: 'CLIENT_KEY_SUBJECT_MISMATCH', stage: 'pay-ticket', at: new Date().toISOString() }).catch(() => undefined);
        return signatureRefused();
      }
      if (rec.boundaryId !== env.BOUNDARY_ID || !/^ADMIT/.test(rec.effect ?? '') || !(rec.reasonCodes ?? []).includes('CREDENTIAL_PREDICATE_HELD')) return json({ error: 'predicate_not_held', says: 'a ticket is issued only on an ADMIT where the predicates this door asks were held in zero knowledge' }, 403);
      const admittedAt = Date.parse(String((r.body as { at?: string }).at ?? rec.at ?? '')) / 1000;
      const window = mp.predicateWindowSeconds ?? 900;
      if (!admittedAt || Math.floor(Date.now() / 1000) - admittedAt > window) return json({ error: 'predicate_stale', says: `the admission is older than ${window}s — prove again` }, 403);
      // The payer treasury is declared at issue and bound into the ticket: a transfer from anyone else settles nothing (audit H-23).
      const asked = (await req.json().catch(() => ({}))) as { payer?: string };
      if (!/^0x[0-9a-fA-F]{40}$/.test(asked.payer ?? '')) return json({ error: 'payer_required', hint: '{ payer: <the treasury that will pay> } — the ticket is settled only by a transfer from it' }, 400);
      const payer = asked.payer!.toLowerCase();
      const ttl = mp.ticketTtlSeconds ?? 900;
      const expiresAt = Math.floor(Date.now() / 1000) + ttl;
      const terms = paymentTermsFor(env, mp, r.body);
      const decimals = terms.decimals ?? 6;
      // THE EXACT AMOUNT IS UNIQUE among this treasury's open tickets in this asset on this chain, and ONE ticket is outstanding per
      // admission and purpose (audit H-23): both reserved in ONE ledger transaction, until a day past expiry for the amount (a late
      // payment of an expired ticket is not another ticket's either) and until expiry for the outstanding row. A refused issue —
      // a ticket already outstanding, or every amount held — reserves nothing.
      const refBase = `member-${receiptId.slice(-12)}-${crypto.randomUUID().slice(0, 8)}`;
      const plan = await ticketAmountPlan(env.DOOR_SECRET, refBase, terms.amount, decimals);
      if (!plan) return json({ error: 'asset_too_coarse', says: 'this asset cannot carry a per-ticket amount; no ticket is issued' }, 503);
      const issued = await ledger(env).issue({ outstandingId: `${receiptId}|${terms.purpose ?? 'membership'}`, outstandingExpiresAt: new Date(expiresAt * 1000).toISOString(), amountPrefix: `${terms.chainId}:${terms.asset.toLowerCase()}:${terms.payee.toLowerCase()}:`, base: plan.base.toString(), h: plan.h.toString(), space: plan.space.toString(), refBase, reservationExpiresAt: new Date((expiresAt + 86400) * 1000).toISOString() }).catch(() => null);
      if (!issued || issued.status !== 200) return json({ error: 'ledger_unavailable' }, 503);
      if (issued.body.result === 'ticket_outstanding') return json({ error: 'ticket_outstanding', says: 'this admission already holds a ticket for this purpose; settle it or wait for it to expire' }, 409);
      if (issued.body.result !== 'ISSUED') return json({ error: 'ticket_amounts_exhausted', says: 'too many open tickets to this treasury; try again later' }, 503);
      const reference = String(issued.body.reference); const units = BigInt(String(issued.body.units));
      const ticket = await hmacHex(env.DOOR_SECRET, `pay-ticket|${reference}|${terms.chainId}|${terms.payee.toLowerCase()}|${terms.asset.toLowerCase()}|${units}|${receiptId}|${expiresAt}|${payer}`);
      const amount = formatUnits(units, decimals);
      await ledger(env).audit.append({ kind: 'door.pay-ticket', effect: 'ADMIT', reference, admissionReceipt: receiptId, actingAgentId: rec.actingAgentId, amount, chainId: terms.chainId, ...(terms.issuer ? { issuer: terms.issuer } : {}), at: new Date().toISOString() }).catch(() => undefined);
      return json({ reference, payee: terms.payee, asset: terms.asset, amount, amountUnits: units.toString(), listPrice: terms.amount, decimals, symbol: terms.symbol ?? '', chainId: terms.chainId, purpose: terms.purpose ?? 'membership', expiresAt, ticket, admissionReceipt: receiptId, says: `pay EXACTLY ${amount} ${terms.symbol ?? ''} — this ticket's own amount, its reference on the chain — from the declared payer treasury under YOUR mandate; any other amount settles nothing. Then POST /federation/pay-ticket/settled { reference, ticket, txHash, payer, admissionReceipt, expiresAt } and the organization records the acceptance beside your predicate admission` });
    }
    if (req.method === 'POST' && p === '/federation/pay-ticket/settled') {
      const mp = register().doors.find((d) => d.url === env.PUBLIC_ORIGIN)?.membershipPayments;
      if (!mp || !env.DOOR_SECRET) return json({ error: 'door_unconfigured' }, 503);
      const b = (await req.json().catch(() => ({}))) as { reference?: string; ticket?: string; txHash?: string; admissionReceipt?: string; expiresAt?: number; payer?: string };
      if (!b.reference || !b.ticket || !/^0x[0-9a-fA-F]{64}$/.test(b.txHash ?? '') || !b.admissionReceipt || !b.expiresAt || (b.payer !== undefined && !/^0x[0-9a-fA-F]{40}$/.test(b.payer))) return json({ error: 'invalid_request', hint: '{ reference, ticket, txHash, payer, admissionReceipt, expiresAt }' }, 400);
      const adm = await ledger(env).receipt(b.admissionReceipt);
      if (adm.status !== 200) return json({ error: 'admission_receipt_unknown' }, 403);
      // Settled by the agent the admission named (the signing key's binding), never by whoever learnt the reference.
      if (!sameAgent(sig!.subject, String((adm.body as { record?: { actingAgentId?: string } }).record?.actingAgentId ?? ''))) {
        await ledger(env).audit.append({ kind: 'door.authentication', effect: 'DENY', code: 'CLIENT_KEY_SUBJECT_MISMATCH', stage: 'pay-ticket/settled', at: new Date().toISOString() }).catch(() => undefined);
        return signatureRefused();
      }
      const terms = paymentTermsFor(env, mp, adm.body);
      const decimals = terms.decimals ?? 6;
      let units: bigint | null = b.payer ? await ticketAmountUnits(env.DOOR_SECRET, b.reference, terms.amount, decimals) : null;
      if (units !== null && !sameMac(await hmacHex(env.DOOR_SECRET, `pay-ticket|${b.reference}|${terms.chainId}|${terms.payee.toLowerCase()}|${terms.asset.toLowerCase()}|${units}|${b.admissionReceipt}|${b.expiresAt}|${b.payer!.toLowerCase()}`), String(b.ticket))) units = null;
      // A TICKET OF THE FORM ISSUED BEFORE H-23's FIX (no payer, list price), honoured for ITS OWN LIFETIME only: the door no longer
      // mints that form, so every such ticket was issued before this code ran and expires within one ticket lifetime of it. It is
      // settled under its old terms (any payer, at least the list price), still after its issue time, still one transaction per
      // ticket. A new ticket never verifies under it (its MAC is over another string), so the new binding is not weakened.
      let v1 = false;
      if (units === null) {
        const issuedAt = b.expiresAt - (mp.ticketTtlSeconds ?? 900);
        const v1Mac = await hmacHex(env.DOOR_SECRET, `pay-ticket|${b.reference}|${terms.chainId}|${terms.payee.toLowerCase()}|${terms.asset.toLowerCase()}|${terms.amount}|${b.admissionReceipt}|${b.expiresAt}`);
        try { if (sameMac(v1Mac, String(b.ticket)) && issuedAt <= Math.floor(Date.now() / 1000)) { units = parseUnits(terms.amount, decimals); v1 = true; } } catch { units = null; }
        if (units === null) return json({ error: 'ticket_invalid' }, 403);
      }
      if (b.expiresAt < Math.floor(Date.now() / 1000)) return json({ error: 'ticket_expired' }, 403);
      // THE TRANSFER, read from the chain BEFORE any single-use row is spent (a not-yet-mined or unreadable transaction burns nothing),
      // on the TERMS' chain — the organization's own; unreachable is a refusal (ADR-0012: the receipt of THIS transaction, never a log scan).
      const pc = clientFor(env, terms.chainId)?.pub;
      if (!pc) return json({ error: 'chain_unreachable', says: `this door cannot read eip155:${terms.chainId}` }, 503);
      let txr: Awaited<ReturnType<typeof pc.getTransactionReceipt>> | null = null;
      try { txr = await pc.getTransactionReceipt({ hash: b.txHash as Hex }); } catch { txr = null; }
      if (!txr || txr.status !== 'success') return json({ error: 'transfer_not_found', says: 'no successful transaction with that hash on this chain' }, 404);
      const TRANSFER = keccak256(toHex('Transfer(address,address,uint256)'));
      const declaredPayer = v1 ? null : b.payer!.toLowerCase();
      // EXACTLY this ticket's amount (audit H-23): the amount is the ticket's reference, so a transfer made for another ticket — even
      // from the same treasury, even one an attacker watched land — does not match this one.
      const hit = txr.logs.find((l) => l.address.toLowerCase() === terms.asset.toLowerCase() && l.topics[0] === TRANSFER && l.topics[1] && (declaredPayer === null || `0x${l.topics[1].slice(26)}`.toLowerCase() === declaredPayer) && l.topics[2] && `0x${l.topics[2].slice(26)}`.toLowerCase() === terms.payee.toLowerCase() && (v1 ? BigInt(l.data) >= units! : BigInt(l.data) === units));
      if (!hit) return json({ error: 'transfer_mismatch', says: `the transaction moved no transfer of exactly this ticket's ${formatUnits(units, decimals)} ${terms.symbol ?? ''} from the ticket's payer treasury to the organization's treasury` }, 403);
      // Made AFTER the ticket was issued (issue time = expiry - ttl, both bound by the MAC): an earlier transfer settles nothing (audit H-23).
      const issuedAt = b.expiresAt - (mp.ticketTtlSeconds ?? 900);
      let blockAt = 0;
      try { blockAt = Number((await pc.getBlock({ blockNumber: txr.blockNumber })).timestamp); } catch { blockAt = 0; }
      if (!blockAt) return json({ error: 'transfer_time_unreadable', says: 'the block time of that transaction could not be read' }, 503);
      if (blockAt < issuedAt) return json({ error: 'transfer_before_ticket', says: 'the transfer predates the ticket' }, 403);
      // ONE transaction settles ONE ticket (per chain), and one ticket settles once — both claims and the receipt in one ledger
      // transaction (audit H-23): a refusal spends nothing, and no claim is spent without its receipt.
      const settled = await ledger(env).settle({ txClaim: `${terms.chainId}:${b.txHash!.toLowerCase()}`, reference: b.reference, txHash: b.txHash!.toLowerCase(), expiresAt: new Date((b.expiresAt + 86400) * 1000).toISOString(),
        record: { kind: 'door.payment', effect: 'ADMIT', reference: b.reference, admissionReceipt: b.admissionReceipt, txHash: b.txHash!.toLowerCase(), payee: terms.payee.toLowerCase(), asset: terms.asset.toLowerCase(), chainId: terms.chainId, amount: units.toString(), purpose: terms.purpose ?? 'membership', at: new Date().toISOString() } }).catch(() => null);
      if (!settled || settled.status !== 200) return json({ error: 'ledger_unavailable', says: 'nothing was recorded and nothing spent; send the same settlement again' }, 503);
      if (settled.body.result === 'transfer_already_settled') return json({ error: 'transfer_already_settled', says: 'this transaction has already settled a ticket' }, 409);
      if (settled.body.result === 'ticket_already_settled') return json({ error: 'ticket_already_settled', says: 'one ticket settles once' }, 409);
      const rcpt = { receiptRef: String(settled.body.receiptRef), recordHash: String(settled.body.recordHash) };
      return json({ accepted: true, reference: b.reference, txHash: b.txHash!.toLowerCase(), payee: terms.payee, chainId: terms.chainId, amount: units.toString(), receipt: rcpt, says: 'accepted into the organization\'s treasury — recorded beside the predicate admission that earned the ticket. The door stores no payer; the transfer itself is public on chain and names the paying treasury, so this does not make the payment unlinkable (P10-federation-12)' });
    }
    if (req.method === 'GET' && p === '/federation/receipts') {
      // THE PUBLIC FACE OF THE LEDGER CARRIES NO SUBJECT (spec 442 §7.6, finding P4): counts, decision codes, and a
      // subjectDigest (HMAC under the door's secret) so a reader can tell "the same visitor again" from "another one" and
      // nothing else. No receipt ids (the id is the capability to read the full record), no acting account, no bodies.
      const r = await ledger(env).recent();
      if (r.status !== 200) return json(r.body, r.status);
      return json(await minimizeReceipts(env, (r.body as { receipts?: Array<{ record?: Record<string, unknown>; at?: string }> }).receipts ?? []), 200, { 'cache-control': 'public, max-age=10' });
    }
    if (req.method === 'GET' && p.startsWith('/federation/receipts/')) {
      const r = await ledger(env).receipt(p.slice('/federation/receipts/'.length));
      return json(r.body, r.status);
    }
    if (req.method === 'POST' && (p === '/federation/knock' || p === '/a2a' || p === '/api/a2a')) {
      const rawBody = new Uint8Array(await req.arrayBuffer());
      const k = await admit(req, env, rawBody, sig!);
      if (k instanceof Response) return k;
      const admitted = k.decision.effect === 'ADMIT' || k.decision.effect === 'ADMIT_CONSTRAINED';
      const headers = { 'x-ap-admission-receipt': k.decision.receiptRef, 'x-ap-admission-effect': k.decision.effect };
      const summary = { effect: k.decision.effect, reasonCodes: k.publicReasons, receiptRef: k.decision.receiptRef, decisionId: k.decision.decisionId, evaluatedAt: k.decision.evaluatedAt, actingAgentId: k.actingAgentId, presentationRef: k.presentationRef, standing: k.standing, credential: k.credential, says: admitted ? 'admitted on evidence; whether anything runs is the estate\'s own mandate, verified per step' : k.publicReasons.includes('NO_AFFIRMATIVE_OPINION') ? 'refused at admission: the request cited no evidence this door judges (a foreign-estate presentation or a credential presentation) — an authenticated visitor with nothing to show is not admitted' : 'refused at admission' };
      if (p === '/federation/knock') return json(summary, admitted ? 200 : 403, headers);
      if (!admitted) return json({ error: 'admission denied', ...summary }, 403, headers);
      // ── 4. Forward the exact bytes; the evidence rides in headers the origin may read and may ignore ──
      const fwd = new Headers();
      // The RFC 9421 signature was over THIS door's authority and was spent here (its nonce is consumed): it is not forwarded.
      req.headers.forEach((v, h) => { if (!h.startsWith('x-ap-') && h !== 'host' && h !== 'content-length' && h !== 'workload-identity-token' && h !== 'signature' && h !== 'signature-input') fwd.set(h, v); });
      fwd.set('x-ap-admission-receipt', k.decision.receiptRef);
      fwd.set('x-ap-admission-boundary', env.BOUNDARY_ID);
      // A bearer-grade admission (ACCEPT_BEARER_V1) is NOT the subject's standing: the estate's door is told nothing
      // about standing for it. The grade is on the receipt (`FOREIGN_ESTATE_BEARER_GRADE`) and in the knock's summary.
      if (k.standing && k.standing.grade === 'standing') fwd.set('x-ap-foreign-standing', `${k.standing.estateId}:${k.standing.set}@${k.standing.sequence}`);
      // The predicate held, as evidence the origin may read: which facet, which program, at which status sequence. No claim.
      if (k.credential) fwd.set('x-ap-credential-predicate', originPredicateHeader(k.credential));
      let origin: Response;
      // ORIGIN_A2A is the receiving agent's A2A JSON-RPC door itself (the edge-addressed form `<edge>/api/a2a/<handle>`
      // when the estate mints no per-agent hosts, spec 346 §5); the path the presenter used is this door's, not the origin's.
      try { origin = await fetch(`${env.ORIGIN_A2A}${url.search}`, { method: 'POST', headers: fwd, body: rawBody, signal: AbortSignal.timeout(30_000) }); }
      catch (e) { return json({ error: 'origin_unreachable', detail: e instanceof Error ? e.message : String(e), ...summary }, 502, headers); }
      const out = new Headers(origin.headers);
      for (const [h, v] of Object.entries({ ...CORS, ...headers })) out.set(h, v);
      return new Response(origin.body, { status: origin.status, headers: out });
    }
    return json({ error: 'not_found' }, 404);
  },
};
