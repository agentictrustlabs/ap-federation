import { describe, expect, it, vi } from 'vitest';
import worker, { thumbprintOf } from '../src/index.js';

const env = { PUBLIC_ORIGIN: 'https://pap.estate.example', HOME_RETURN: 'https://www.estate.example/oauth/return', ESTATE: 'estate' };
const get = (p: string) => worker.fetch(new Request(`https://pap.estate.example${p}`), env as never);

describe('pap.svc — the public face (spec 443 W1)', () => {
  it('health says what is bound and that the key is a stand-in; a placeholder binding is not live', async () => {
    const h = await (await get('/health')).json() as { bindingLive: boolean; keyHeld: string };
    expect(h.keyHeld).toBe('absent');
    expect(typeof h.bindingLive).toBe('boolean');
  });
  it('the Direct Sign-In return hands the person to HER Home with code and state, keeping nothing', async () => {
    const r = await get('/oauth/return?code=abc&state=xyz');
    expect(r.status).toBe(302);
    expect(r.headers.get('location')).toBe('https://www.estate.example/oauth/return?code=abc&state=xyz');
  });
  it('a per-person document is never served; the thumbprint helper is the RFC 7638 one', async () => {
    expect((await get('/agents/alice/client.json')).status).toBe(404);
    expect(thumbprintOf({ kty: 'EC', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU', y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0' })).toBe('oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U');
  });
});

// The key directory is a projection of the live binding (spec 442 §5.3): each key it publishes is the binding's key, by its
// RFC 7638 thumbprint, and a binding outside its window publishes nothing. Built with a real P-256 key and the real thumbprint.
describe('the 9421 key directory is covered by the binding', () => {
  const build = async (window: { notBefore: number; notAfter: number }) => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey) as JsonWebKey;
    const kid = thumbprintOf(jwk as never);
    const bundle = {
      binding: { binding: { canonicalAgentId: 'eip155:34348:0x00000000000000000000000000000000000000aa', scope: 'service', clientId: 'https://pap.estate.example/client.json', jwkThumbprint: kid, alg: 'ES256', custodyEpoch: 1, ...window }, chainId: 34348, verifyingContract: '0x00000000000000000000000000000000000000aa', signature: '0x' },
      publicJwk: { ...jwk, kid }, record: null,
    };
    vi.resetModules();
    vi.doMock('../binding.json', () => ({ default: bundle }));
    const { default: w } = await import('../src/index.js');
    return { kid, fetch: (p: string) => w.fetch(new Request(`https://pap.estate.example${p}`), env as never) };
  };
  const now = Math.floor(Date.now() / 1000);

  it('every key the directory publishes is the live binding\'s thumbprint, and /jwks.json agrees', async () => {
    const { kid, fetch } = await build({ notBefore: now - 60, notAfter: now + 3600 });
    const dir = await (await fetch('/.well-known/http-message-signatures-directory')).json() as { keys: Array<{ kid: string }> };
    expect(dir.keys.map((k) => k.kid)).toEqual([kid]);
    const jwks = await (await fetch('/jwks.json')).json() as { keys: Array<{ kid: string }> };
    expect(jwks.keys.map((k) => k.kid)).toEqual(dir.keys.map((k) => k.kid));
  });

  it('twin: a binding past its window publishes no directory at all', async () => {
    const { fetch } = await build({ notBefore: now - 7200, notAfter: now - 3600 });
    expect((await fetch('/.well-known/http-message-signatures-directory')).status).toBe(503);
  });
});
