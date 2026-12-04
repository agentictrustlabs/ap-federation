// RFC 9421 HTTP MESSAGE SIGNATURES, OUTBOUND — what our agent signs a request with at a door that verifies the strict
// profile (Ring 0 spec 450 §5.3; spec 442 §6; the ap-federation door since 2026-12-04).
//
// The signature base is NOT built here: it is Ring 0's `httpSignatureBase` (admission), the same function the door verifies
// with, applied to the `Signature-Input` this module writes. This module only chooses the covered components and the
// parameters, computes the RFC 9530 `Content-Digest`, and asks a `JwsSignerPort` to sign (ES256, raw `r||s` — which is
// exactly RFC 9421's `ecdsa-p256-sha256` signature encoding).
//
// The key is a CLIENT KEY, bound to the agent it presents for by a `ClientKeyBindingV1` the agent signed (spec 442 §3). The
// binding travels beside the request (`x-ap-client-key-binding`) and is covered by the signature, as is every other `x-ap-`
// header the request carries (the request proof, the challenge, the presentations): one signature over everything the door
// reads. It is EVIDENCE of which key made the request — never authority.
//
// Ring 0 has no outbound signer yet (spec 450 audit matrix, row "Authentication"); this one should move there. Until then it
// is the only place in this repository that writes `Signature-Input`.
import { httpSignatureBase, parseSignatureInput, rfc7638Thumbprint } from '@agenticprimitives/admission';
import { buildSignedClientKeyBinding, type ClientKeyBindingV1, type SignedClientKeyBindingV1 } from '@agenticprimitives/agent-profile';
import type { JwsSignerPort } from '@agenticprimitives/key-custody';
import { b64url } from './jws.js';

const enc = new TextEncoder();
const b64 = (b: Uint8Array): string => btoa(String.fromCharCode(...b));

/** The header the binding rides in: base64url(JSON `{ binding: SignedClientKeyBindingV1, jwk }`). */
export const CLIENT_KEY_BINDING_HEADER = 'x-ap-client-key-binding';
/** The strict profile's bound (Ring 0 `STRICT_MAX_LIFETIME_SECONDS`): `expires − created` never exceeds it. */
export const MAX_SIGNATURE_LIFETIME_SECONDS = 60;

/** RFC 9530 `Content-Digest: sha-256=:<base64>:` over the exact bytes sent (the empty body included). */
export async function contentDigest(body: Uint8Array | string): Promise<string> {
  const bytes = typeof body === 'string' ? enc.encode(body) : body;
  return `sha-256=:${b64(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as unknown as ArrayBuffer)))}:`;
}

/** The binding header's value for a signed binding and the public JWK it names. */
export function clientKeyBindingHeader(signed: SignedClientKeyBindingV1, jwk: JsonWebKey, workloadBinding?: SignedClientKeyBindingV1): string {
  const pub = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, ...(jwk.y ? { y: jwk.y } : {}) };
  return b64url(enc.encode(JSON.stringify({ binding: signed, jwk: pub, ...(workloadBinding ? { workloadBinding } : {}) })));
}

export interface SignHttpRequestInput {
  method: string;
  url: string;
  /** Every header the request will carry. Each `x-ap-*` header among them is covered. */
  headers: Record<string, string>;
  /** The exact body bytes (or string) that will be sent; '' for none. */
  body: Uint8Array | string;
}
export interface SignHttpRequestOptions {
  /** Unix seconds; injected for tests. */
  now?: number;
  /** `expires − created`; default 30, at most 60 (the strict profile). */
  lifetimeSeconds?: number;
  /** Single-use; default 16 random bytes, base64url. */
  nonce?: string;
  label?: string;
  /** Override the covered components (tests: a twin that leaves something out). */
  components?: string[];
}

/**
 * The headers to ADD to a request so it verifies under the strict profile: `content-digest`, `signature-input`,
 * `signature`. Covered, in order: `@method` `@authority` `@path` (`@query` when there is one) `content-digest`, then every
 * `x-ap-*` header present. Parameters: `created`, `expires`, `nonce`, `keyid` (the key's RFC 7638 thumbprint). No `alg`
 * parameter: the algorithm is the one the binding names (RFC 9421 §3.2 — determined by the key), so a request cannot
 * claim a weaker one.
 */
export async function signHttpRequest(input: SignHttpRequestInput, key: JwsSignerPort, opts: SignHttpRequestOptions = {}): Promise<Record<string, string>> {
  const lifetime = opts.lifetimeSeconds ?? 30;
  if (!(lifetime > 0 && lifetime <= MAX_SIGNATURE_LIFETIME_SECONDS)) throw new Error(`lifetime must be in (0, ${MAX_SIGNATURE_LIFETIME_SECONDS}] seconds`);
  const u = new URL(input.url);
  const created = opts.now ?? Math.floor(Date.now() / 1000);
  const nonce = opts.nonce ?? b64url(crypto.getRandomValues(new Uint8Array(16)));
  const label = opts.label ?? 'sig1';
  const headers: Record<string, string> = { ...lowerKeys(input.headers), 'content-digest': await contentDigest(input.body) };
  const covered = opts.components ?? [
    '@method', '@authority', '@path', ...(u.search.length > 1 ? ['@query'] : []), 'content-digest',
    ...Object.keys(headers).filter((h) => (h.startsWith('x-ap-') || h === 'workload-identity-token')).sort(),
  ];
  const keyid = key.kid;
  const sigInput = `${label}=(${covered.map((c) => `"${c}"`).join(' ')});created=${created};expires=${created + lifetime};nonce="${nonce}";keyid="${keyid}"`;
  const parsed = parseSignatureInput(sigInput)[0]!;
  const base = httpSignatureBase(parsed, {
    method: input.method, authority: u.host, path: u.pathname, ...(u.search.length > 1 ? { query: u.search.slice(1) } : {}), scheme: u.protocol === 'http:' ? 'http' : 'https', headers,
  });
  const sig = await key.sign(enc.encode(base));
  return { 'content-digest': headers['content-digest']!, 'signature-input': sigInput, signature: `${label}=:${b64(sig)}:` };
}

/**
 * A `ClientKeyBindingV1` an ACCOUNT signs for its own client key — the shape a visiting agent (a pairwise account, a test
 * agent) carries to a door. `signDigest` signs the 32-byte EIP-712 digest as the account (raw ECDSA for an EOA; the
 * account's ERC-1271-valid signature for a Smart Agent). `custodyEpoch` is the account's current epoch (0 for an account with
 * no custody governance). A door caps how long a binding of an account with no custody epoch may live (24 h at the
 * ap-federation door): re-bind per day, it costs one signature.
 */
export async function bindClientKey(input: {
  chainId: number; account: `0x${string}`; key: JwsSignerPort; signDigest: (digest: `0x${string}`) => Promise<`0x${string}`>;
  clientId: string; scope?: 'service' | 'person' | 'workload'; custodyEpoch?: number; ttlSeconds?: number; now?: number;
}): Promise<{ signed: SignedClientKeyBindingV1; header: string }> {
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const jwk = input.key.publicJwk();
  const thumb = await rfc7638Thumbprint(jwk);
  if (thumb !== input.key.kid) throw new Error('the signer\'s kid is not the RFC 7638 thumbprint of its public JWK');
  const binding: ClientKeyBindingV1 = {
    canonicalAgentId: `eip155:${input.chainId}:${input.account.toLowerCase()}`, scope: input.scope ?? 'service', clientId: input.clientId,
    jwkThumbprint: thumb, alg: 'ES256', custodyEpoch: input.custodyEpoch ?? 0, notBefore: now - 60, notAfter: now + (input.ttlSeconds ?? 3600),
  };
  const signed = await buildSignedClientKeyBinding({ binding, chainId: input.chainId, smartAgent: input.account.toLowerCase() as `0x${string}`, signer: input.signDigest, posture: { naming: 'public' } });
  return { signed, header: clientKeyBindingHeader(signed, jwk) };
}

/** An ephemeral ES256 key in WebCrypto — a `JwsSignerPort` for a run that needs a fresh client key and holds it nowhere. */
export async function ephemeralEs256Key(): Promise<JwsSignerPort> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])) as CryptoKeyPair;
  const raw = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  const kid = (await rfc7638Thumbprint(raw))!;
  const jwk = { kty: 'EC' as const, crv: 'P-256' as const, x: raw.x!, y: raw.y!, kid };
  return {
    alg: 'ES256', kid,
    async sign(message: Uint8Array) { return new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, message as unknown as ArrayBuffer)); },
    publicJwk: () => jwk,
  };
}

function lowerKeys(h: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) out[k.toLowerCase()] = v;
  return out;
}
