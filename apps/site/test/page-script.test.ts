import { describe, it, expect } from 'vitest';
import site from '../src/index';

// The page is one inline script inside a template literal: an escape the template eats breaks every view at once
// (2026-12-20, `/^https:\/\//` arrived as `/^https:///`). Parse what the browser would run.
describe('the page', () => {
  it("its inline script parses", async () => {
    const html = await (await site.fetch(new Request('https://fed.example/'), { PUBLIC_ORIGIN: 'https://fed.example', DIRECTORY: { fetch: async () => Response.json({ towns: [] }) } })).text();
    const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]!);
    expect(scripts.length).toBeGreaterThan(0);
    for (const s of scripts) expect(() => new Function(s)).not.toThrow();
  });
});
