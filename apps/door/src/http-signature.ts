// THE DOOR'S TRANSPORT SIGNATURE — RFC 9421 under the STRICT profile (Ring 0 spec 450 §5.3; spec 442 §6), enforced on every
// route that writes, decides or forwards (2026-12-04, audit B9 / AIMS W2 F2).
//
// What a request must carry, all of it, or it is refused before anything else is read:
//   - `Signature-Input` / `Signature` — one signature, verified by Ring 0's `verifyHttpSignature({ strictProfile })`: covers
//     `@method`, `@authority`, `@path` (and the query when there is one) and `content-digest` (recomputed over the bytes that
//     arrived, the empty body included); `created` and `expires` with a lifetime of at most 60 s; a `nonce` spent ONCE in this
//     door's ledger (a serving-plane row that expires with the signature); `keyid` = the key's RFC 7638 thumbprint.
//   - EVERY `x-ap-*` header the request carries is covered too (the request proof, the challenge, the presentations, the
//     binding): one signature over everything the door reads. Checked here, before the Ring 0 verifier, as a coverage rule.
//   - `x-ap-client-key-binding` — base64url(JSON `{ binding: SignedClientKeyBindingV1, jwk }`): the account's EIP-712 statement
//     that THIS key presents for it (spec 442 §3). The key resolves ONLY through it — a `keyid` it does not name is unknown,
//     never looked up elsewhere (ADR-0013) — and the binding is then verified on the account's own chain (`./client-key.ts`):
//     its signature in the account's own voice, its custody epoch current, its window, and for a Smart Agent its row live in
//     `atl:clientKeys` (the explicit revocation). Its subject must be the agent the route says is calling (the request proof's
//     acting agent; the admission's acting agent for a ticket).
//
// What it is: EVIDENCE of which client key made this request, recorded on the admission request as transport evidence
// (`optionalTransportEvidence.httpSignature`). What it is not: authentication of a principal, a grant, or a reason to skip any
// stage — the request proof, admission and the estate's own mandate still decide (ADR-0057's order is unchanged).
// One mechanism: a request that fails here is refused; there is no unsigned path behind it.
import { verifyHttpSignature, rfc7638Thumbprint, webCryptoHttpSignatureVerifier, type HttpSignatureEvidence, type HttpSignatureNonceStore, type HttpSignatureAlg } from '@agenticprimitives/admission';
import type { SignedClientKeyBindingV1 } from '@agenticprimitives/agent-profile';

export const CLIENT_KEY_BINDING_HEADER = 'x-ap-client-key-binding';

/**
 * THE PUBLIC ROUTES — the only ones that take no signature, each because it writes nothing a stranger could abuse and decides
 * nothing: discovery and health documents, a stateless challenge (an HMAC'd nonce bound to the subject it names; it holds no
 * row and is useless without that subject's signatures), and receipts (counts; or one receipt by its unguessable id, which is
 * the capability). Everything else at the door is signed, and a route added later is signed unless it is added HERE.
 */
export const PUBLIC_ROUTES: ReadonlyArray<{ method: string; path: string | RegExp; why: string }> = [
  { method: 'OPTIONS', path: /.*/, why: 'CORS preflight' },
  { method: 'GET', path: '/', why: 'health' },
  { method: 'POST', path: '/trqp/authorization', why: 'read-only public accreditation evidence' },
  { method: 'POST', path: '/trqp/recognition', why: 'read-only public recognition policy evidence' },
  { method: 'GET', path: '/health', why: 'health' },
  { method: 'POST', path: '/federation/challenge', why: 'a stateless nonce for a named subject; no row, no decision' },
  { method: 'GET', path: '/federation/challenge', why: 'answers 405 with how to ask (a subject never rides in a URL)' },
  { method: 'GET', path: '/federation/credentials', why: 'the door\'s published credential policy' },
  { method: 'GET', path: '/federation/receipts', why: 'counts, codes and subject digests' },
  { method: 'GET', path: /^\/federation\/receipts\/[^/]+$/, why: 'one receipt by its unguessable id (the id is the capability)' },
];
export const isPublicRoute = (method: string, path: string): boolean =>
  PUBLIC_ROUTES.some((r) => r.method === method.toUpperCase() && (typeof r.path === 'string' ? r.path === path : r.path.test(path)));

export type SignatureRefusal =
  | 'HTTP_SIGNATURE_ABSENT' | 'CLIENT_KEY_BINDING_ABSENT' | 'CLIENT_KEY_BINDING_MALFORMED' | 'CLIENT_KEY_JWK_MISMATCH'
  | 'HTTP_SIGNATURE_HEADER_UNCOVERED' | 'CLIENT_KEY_SUBJECT_MISMATCH' | `CLIENT_KEY_${string}` | `HTTP_SIGNATURE_${string}`;

/** The binding's on-chain verdict, injected (`./client-key.ts` reads the chain; tests inject). */
export type BindingVerifier = (signed: SignedClientKeyBindingV1, now: number, purpose?: 'workload' | 'attached-workload') => Promise<{ ok: true } | { ok: false; code: string; detail?: string }>;

export interface DoorSignatureInput {
  req: Request;
  rawBody: Uint8Array;
  /** The CAIP-10 agent the route says is calling; the binding must be this agent's. `null`: the binding's own subject is the caller. */
  expectSubject: string | null;
  verifyBinding: BindingVerifier;
  nonces: HttpSignatureNonceStore;
  now: number;
}
export type DoorSignatureVerdict =
  | { ok: true; evidence: HttpSignatureEvidence; subject: string; binding: SignedClientKeyBindingV1; workloadBinding?: SignedClientKeyBindingV1 }
  | { ok: false; code: SignatureRefusal; detail?: string };

interface BindingEnvelope { binding: SignedClientKeyBindingV1; jwk: JsonWebKey; workloadBinding?: SignedClientKeyBindingV1 }

function decodeEnvelope(v: string | null): BindingEnvelope | null {
  if (!v || v.length > 8192) return null;
  try {
    const o = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(v.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)))) as BindingEnvelope;
    return o && typeof o === 'object' && o.binding && typeof o.binding === 'object' && o.binding.binding && o.jwk && typeof o.jwk === 'object' ? o : null;
  } catch { return null; }
}
const sameAgent = (a: string, b: string): boolean => {
  const m = /^eip155:(\d+):(0x[0-9a-fA-F]{40})$/; const x = m.exec(a); const y = m.exec(b);
  return !!x && !!y && x[1] === y[1] && x[2]!.toLowerCase() === y[2]!.toLowerCase();
};

/** Strict verification of one request. Cheap structure → the signature (Ring 0, nonce spent last) → the binding on chain. */
export async function verifyDoorSignature(i: DoorSignatureInput): Promise<DoorSignatureVerdict> {
  const h = i.req.headers;
  if (!h.get('signature-input') || !h.get('signature')) return { ok: false, code: 'HTTP_SIGNATURE_ABSENT' };
  const rawEnvelope = h.get(CLIENT_KEY_BINDING_HEADER);
  if (!rawEnvelope) return { ok: false, code: 'CLIENT_KEY_BINDING_ABSENT' };
  const env = decodeEnvelope(rawEnvelope);
  if (!env) return { ok: false, code: 'CLIENT_KEY_BINDING_MALFORMED' };
  const b = env.binding.binding;
  // The JWK must be PUBLIC, of the binding's algorithm, and the very key the binding names.
  if ((env.jwk as { d?: unknown }).d !== undefined) return { ok: false, code: 'CLIENT_KEY_BINDING_MALFORMED', detail: 'a private key in the binding header' };
  const alg = b.alg as HttpSignatureAlg;
  const jwkFits = alg === 'ES256' ? env.jwk.kty === 'EC' && env.jwk.crv === 'P-256' : alg === 'EdDSA' ? env.jwk.kty === 'OKP' && env.jwk.crv === 'Ed25519' : false;
  if (!jwkFits) return { ok: false, code: 'CLIENT_KEY_JWK_MISMATCH', detail: `alg ${String(b.alg)}` };
  const thumb = await rfc7638Thumbprint(env.jwk);
  if (!thumb || thumb !== b.jwkThumbprint) return { ok: false, code: 'CLIENT_KEY_JWK_MISMATCH', detail: 'thumbprint' };
  if (i.expectSubject !== null && !sameAgent(String(b.canonicalAgentId), i.expectSubject)) return { ok: false, code: 'CLIENT_KEY_SUBJECT_MISMATCH' };

  // Every evidence header the door reads is covered. (Ring 0 covers method/authority/path/query/content-digest itself.)
  let covered: string[] = [];
  const m = /^\s*[a-z*][a-z0-9_\-.*]*=\(([^)]*)\)/i.exec(h.get('signature-input') ?? '');
  if (m) covered = (m[1] ?? '').trim().split(/\s+/).map((c) => c.replace(/^"|"$/g, '').toLowerCase());
  const uncovered: string[] = [];
  h.forEach((_v, name) => { const n = name.toLowerCase(); if ((n.startsWith('x-ap-') || n === 'workload-identity-token') && !covered.includes(n)) uncovered.push(n); });
  if (uncovered.length) return { ok: false, code: 'HTTP_SIGNATURE_HEADER_UNCOVERED', detail: uncovered.sort().join(' ') };

  const url = new URL(i.req.url);
  const headers: Record<string, string> = {};
  h.forEach((v, name) => { headers[name.toLowerCase()] = v; });
  const v = await verifyHttpSignature({
    message: { method: i.req.method, authority: url.host, path: url.pathname, ...(url.search.length > 1 ? { query: url.search.slice(1) } : {}), scheme: 'https', headers, body: i.rawBody },
    // The ONE key: the binding's. Its alg is the binding's (a claimed `alg` that differs is refused by the verifier).
    keys: { resolve: async (keyid) => (keyid === b.jwkThumbprint ? webCryptoHttpSignatureVerifier(env.jwk, alg) : null) },
    now: i.now,
    nonces: i.nonces,
    strictProfile: { bindingThumbprint: b.jwkThumbprint },
  });
  if (!v.ok) return { ok: false, code: v.reason, ...(v.detail ? { detail: v.detail } : {}) };

  // The binding, on the account's chain: who stands behind this key, now.
  const hasToken = h.has('workload-identity-token');
  const proofOnly = i.req.method === 'POST' && url.pathname.replace(/\/+$/, '') === '/federation/workload/verify';
  const bv = await i.verifyBinding(env.binding, i.now, proofOnly ? 'workload' : undefined);
  if (!bv.ok) return { ok: false, code: `CLIENT_KEY_${bv.code.toUpperCase()}`, ...(bv.detail ? { detail: bv.detail } : {}) };

  // On an ordinary route the door client still authenticates under its usual purpose. A WIT also
  // needs the account's workload-scoped binding for this same holder key, inside the signed envelope.
  let workloadBinding: SignedClientKeyBindingV1 | undefined;
  if (hasToken || proofOnly) {
    if (hasToken && !v.evidence.coveredComponents.includes('workload-identity-token')) return { ok: false, code: 'HTTP_SIGNATURE_HEADER_UNCOVERED' };
    workloadBinding = proofOnly ? env.binding : env.workloadBinding;
    const workload = workloadBinding?.binding;
    if (!workloadBinding || !workload || workload.scope !== 'workload' || workload.jwkThumbprint !== b.jwkThumbprint ||
        workload.alg !== b.alg || workload.clientId !== b.clientId || !sameAgent(workload.canonicalAgentId, b.canonicalAgentId) ||
        workloadBinding.chainId !== env.binding.chainId || typeof workloadBinding.verifyingContract !== 'string' ||
        workloadBinding.verifyingContract.toLowerCase() !== env.binding.verifyingContract.toLowerCase()) return { ok: false, code: 'CLIENT_KEY_WORKLOAD_BINDING_MISMATCH' };
    if (!proofOnly) {
      const confirmed = await i.verifyBinding(workloadBinding, i.now, 'attached-workload');
      if (!confirmed.ok) return { ok: false, code: `CLIENT_KEY_${confirmed.code.toUpperCase()}` };
    }
  }
  return { ok: true, evidence: v.evidence, subject: String(b.canonicalAgentId), binding: env.binding, ...(workloadBinding ? { workloadBinding } : {}) };
}

/** The ledger DO's atomic replay store as the nonce store Ring 0 asks for (namespace per key; the row expires with the signature). */
export function nonceStoreOf(consume: (input: { namespace: string; replayId: string; digest: string; expiresAt: string }) => Promise<'CONSUMED' | 'REPLAY' | 'CONFLICT'>): HttpSignatureNonceStore {
  return {
    async consume(keyid, nonce, expiresAt) {
      const r = await consume({ namespace: `http-signature:${keyid}`, replayId: nonce, digest: `keyid:${keyid}`, expiresAt: new Date(expiresAt * 1000).toISOString() });
      return r === 'CONSUMED' ? 'consumed' : 'replay';
    },
  };
}
