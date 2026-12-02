// The site's HTML carries a script-blocking Content-Security-Policy, as the PAP door's approval page does (audit P10-federation-7,
// round 2): its own inline script runs by hash; any other script — injected markup, an inline handler — does not.
import { afterEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/index';

const sha256b64 = async (s: string) => btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))));

afterEach(() => { vi.unstubAllGlobals(); });

describe('the site page is served under a CSP (audit P10-federation-7)', () => {
  it('blocks every script but the page\'s own, by hash; no framing, no plugins, fetches to itself only', async () => {
    const r = await worker.fetch(new Request('https://ap-federation.example/'), {} as never);
    expect(r.headers.get('content-type')).toMatch(/^text\/html/);
    const csp = r.headers.get('content-security-policy') ?? '';
    expect(csp).toMatch(/default-src 'none'/);
    expect(csp).toMatch(/frame-ancestors 'none'/);
    expect(csp).toMatch(/connect-src 'self'/);
    expect(csp).not.toMatch(/'unsafe-inline'[^;]*;?\s*$|script-src[^;]*'unsafe-inline'/);
    const html = await r.text();
    const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]!);
    expect(scripts.length).toBe(1);
    expect(csp).toContain(`script-src 'sha256-${await sha256b64(scripts[0]!)}'`);
  });
  it('the scene SVG, opened on its own, runs no script', async () => {
    vi.stubGlobal('fetch', async () => new Response('{}', { status: 503 }));   // the live probes, answered unreachable offline
    const r = await worker.fetch(new Request('https://ap-federation.example/api/scene.svg'), {} as never);
    expect(r.headers.get('content-security-policy') ?? '').toMatch(/default-src 'none'/);
  });
});
