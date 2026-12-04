// Spec 450 §11, draft-ietf-wimse-workload-creds-03. The issuer is pinned in
// deployment config. The HTTP signature at this door proves current possession.
import { importJWK, jwtVerify, type JWK } from 'jose';
import { rfc7638Thumbprint, workloadIdentifierFor, parseWimseAgentIdentifier } from '@agenticprimitives/admission';
import type { DoorSignatureVerdict } from './http-signature';

interface Issuer { issuer: string; audience: string; publicKey: string; trustDomain: string; chainId: number }
type SignedRequest = Extract<DoorSignatureVerdict, { ok: true }>;
const WORKLOAD_MAX_SECONDS = 10 * 60; // Spec 450 §8.1, Faithnet workload credential profile.

export async function verifyWorkloadToken(raw: string | null, cfg: Issuer, signed: SignedRequest, now = new Date()) {
  if (!raw || raw.length > 8192 || !signed.evidence.coveredComponents.includes('workload-identity-token')) return null;
  try {
    const key: JWK = JSON.parse(cfg.publicKey);
    if (key.kty !== 'EC' || key.crv !== 'P-256' || key.d !== undefined || !key.kid) return null;
    const { payload, protectedHeader } = await jwtVerify(raw, await importJWK(key, 'ES256'), {
      algorithms: ['ES256'], typ: 'wit+jwt', issuer: cfg.issuer, requiredClaims: ['iss', 'sub', 'iat', 'exp', 'cnf'],
      currentDate: now, maxTokenAge: WORKLOAD_MAX_SECONDS,
    });
    if (protectedHeader.kid !== key.kid || !Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp) ||
        payload.exp! <= payload.iat! || payload.exp! - payload.iat! > WORKLOAD_MAX_SECONDS) return null;
    if (payload.aud !== undefined && !(Array.isArray(payload.aud) ? payload.aud : [payload.aud]).includes(cfg.audience)) return null;
    const subject = parseWimseAgentIdentifier(String(payload.sub));
    const expected = workloadIdentifierFor(signed.subject, cfg.trustDomain).value;
    if (!subject || subject.chainId !== String(cfg.chainId) || payload.sub !== expected) return null;
    const holder = (payload.cnf as { jwk?: JWK }).jwk;
    const binding = signed.workloadBinding?.binding;
    if (!binding || binding.scope !== 'workload' || !Number.isSafeInteger(binding.notBefore) || !Number.isSafeInteger(binding.notAfter) ||
        payload.iat! < binding.notBefore || payload.exp! > binding.notAfter) return null;
    if (!holder || holder.alg !== 'ES256' || holder.kty !== 'EC' || holder.crv !== 'P-256' || holder.d !== undefined ||
        binding.alg !== 'ES256' || await rfc7638Thumbprint(holder as JsonWebKey) !== binding.jwkThumbprint) return null;
    return { subject: expected, issuer: cfg.issuer, holderKeyThumbprint: binding.jwkThumbprint, expiresAt: payload.exp };
  } catch { return null; }
}
