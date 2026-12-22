// The site's HTML carries a script-blocking Content-Security-Policy, as the PAP door's approval page does (audit P10-federation-7,
// round 2): its own inline script runs by hash; any other script — injected markup, an inline handler — does not.
import { afterEach, describe, expect, it, vi } from 'vitest';
import worker from '../src/index';

const sha256b64 = async (s: string) => btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))));

afterEach(() => { vi.unstubAllGlobals(); });

describe('the site page is served under a CSP (audit P10-federation-7)', () => {
  it('blocks every script but the page\'s own, by hash; no framing, no plugins, fetches to itself only', async () => {
    vi.stubGlobal('fetch', async () => Response.json({ towns: [] }));
    const r = await worker.fetch(new Request('https://ap-federation.example/'), {} as never);
    expect(r.headers.get('content-type')).toMatch(/^text\/html/);
    expect(r.headers.get('cache-control')?.split(/,\s*/)).toContain('no-transform');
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

it('makes the dependency licenses available as plain text', async () => {
  const response = await worker.fetch(new Request('https://ap-federation.example/dependency-licenses.txt'), {} as never);
  expect(response.status).toBe(200);
  expect(response.headers.get('Content-Type')).toMatch(/^text\/plain/);
  const licenses = await response.text();
  expect(licenses).toContain('Dependency lock SHA-256');
  expect(licenses).toContain('Copyright Eemeli Aro');
  expect(licenses).toContain('Copyright (c) 2026 Ethereum Foundation');
  expect(licenses).toContain('@cloudflare/containers 0.3.7');
  expect(licenses).toContain('Copyright (c) 2020 Cloudflare, Inc.');
});
