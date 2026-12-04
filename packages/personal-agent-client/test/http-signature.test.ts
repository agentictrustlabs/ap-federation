// The outbound RFC 9421 signer verifies under Ring 0's STRICT profile — the verifier the ap-federation door runs.
import { describe, expect, it } from 'vitest';
import { verifyHttpSignature, webCryptoHttpSignatureVerifier } from '@agenticprimitives/admission';
import { ephemeralEs256Key, signHttpRequest, CLIENT_KEY_BINDING_HEADER } from '../src/http-signature.js';

const URL_ = 'https://door.example/federation/knock?x=1';
const msgOf = (headers: Record<string, string>, body: string) => ({ method: 'POST', authority: 'door.example', path: '/federation/knock', query: 'x=1', scheme: 'https' as const, headers, body });

describe('signHttpRequest', () => {
  it('covers method, authority, path, query, content-digest and every x-ap- header; verifies strictly; a changed header does not', async () => {
    const key = await ephemeralEs256Key();
    const headers = { 'content-type': 'application/json', 'x-ap-request-proof': 'abc', [CLIENT_KEY_BINDING_HEADER]: 'def' };
    const body = '{"hello":1}';
    const sig = await signHttpRequest({ method: 'POST', url: URL_, headers, body }, key);
    expect(sig['signature-input']).toMatch(/^sig1=\("@method" "@authority" "@path" "@query" "content-digest" "x-ap-client-key-binding" "x-ap-request-proof"\);created=\d+;expires=\d+;nonce="[^"]+";keyid="[^"]+"$/);
    const seen = new Set<string>();
    const verify = (h: Record<string, string>) => verifyHttpSignature({ message: msgOf({ ...h, ...sig }, body), keys: { resolve: async (k) => (k === key.kid ? webCryptoHttpSignatureVerifier(key.publicJwk(), 'ES256') : null) }, nonces: { consume: async (k, n) => (seen.has(k + n) ? 'replay' : (seen.add(k + n), 'consumed')) }, strictProfile: { bindingThumbprint: key.kid } });
    expect((await verify(headers)).ok).toBe(true);
    const changed = await verify({ ...headers, 'x-ap-request-proof': 'abd' });
    expect(changed.ok).toBe(false);
  });
  it('refuses a lifetime over the strict bound', async () => {
    const key = await ephemeralEs256Key();
    await expect(signHttpRequest({ method: 'POST', url: URL_, headers: {}, body: '' }, key, { lifetimeSeconds: 61 })).rejects.toThrow(/lifetime/);
  });
});
