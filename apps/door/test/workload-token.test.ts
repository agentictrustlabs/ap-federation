import { describe, it, expect } from 'vitest';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { rfc7638Thumbprint, workloadIdentifierFor } from '@agenticprimitives/admission';
import type { DoorSignatureVerdict } from '../src/http-signature';
import { verifyWorkloadToken } from '../src/workload-token';

describe('workload transport evidence (WIMSE workload-creds-03)', () => {
  it('requires the intended trust domain, issuer, current time and the holder of the verified HTTP signature', async () => {
    const issuer = await generateKeyPair('ES256'), holder = await generateKeyPair('ES256');
    const holderKey = { ...await exportJWK(holder.publicKey), alg: 'ES256' };
    const trustDomain = 'example.org', agent = 'eip155:34348:0x' + '1'.repeat(40);
    const cfg = { issuer: 'https://identity.example.org', audience: 'https://door.example.org', trustDomain, chainId: 34348,
      publicKey: JSON.stringify({ ...await exportJWK(issuer.publicKey), kid: 'issuer-1' }) };
    const now = Math.floor(Date.now() / 1000), subject = workloadIdentifierFor(agent, trustDomain).value;
    const verified = { subject: agent, evidence: { coveredComponents: ['workload-identity-token'] },
      workloadBinding: { binding: { scope: 'workload', notBefore: now - 30, notAfter: now + 1800, alg: 'ES256', jwkThumbprint: await rfc7638Thumbprint(holderKey) } } } as unknown as Extract<DoorSignatureVerdict, { ok: true }>;
    const issue = (over = {}, key = issuer.privateKey, typ = 'wit+jwt') => new SignJWT({
      iss: cfg.issuer, sub: subject, iat: now, exp: now + 60, cnf: { jwk: holderKey }, ...over,
    }).setProtectedHeader({ typ, alg: 'ES256', kid: 'issuer-1' }).sign(key);
    const token = await issue();
    expect(await verifyWorkloadToken(token, cfg, verified)).toMatchObject({ subject, issuer: cfg.issuer, expiresAt: now + 60 });
    for (const bad of [await issue({ sub: subject.replace('34348','1') }), await issue({ iss: 'https://other.example.org' }),
      await issue({ exp: now }), await issue({ exp: now + 601 }), await issue({ aud: 'other-door' }),
      await issue({ cnf: { jwk: await exportJWK(issuer.publicKey) } }), await issue({}, holder.privateKey), await issue({}, issuer.privateKey, 'JWT')])
      expect(await verifyWorkloadToken(bad, cfg, verified)).toBeNull();
    expect(await verifyWorkloadToken(await issue({ exp: now + 600 }), cfg, verified)).toMatchObject({ expiresAt: now + 600 });
    for (const changed of [{ scope: 'service' as const }, { notBefore: now + 1 }, { notAfter: now + 59 }]) {
      const other = { ...verified, workloadBinding: { ...verified.workloadBinding!, binding: { ...verified.workloadBinding!.binding, ...changed } } };
      expect(await verifyWorkloadToken(token, cfg, other)).toBeNull();
    }
    expect(await verifyWorkloadToken(token, cfg, { ...verified, evidence: { ...verified.evidence, coveredComponents: [] } })).toBeNull();
  });
});
