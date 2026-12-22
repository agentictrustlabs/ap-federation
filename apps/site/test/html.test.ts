import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parseFederation } from '../src/federation';
import { page } from '../src/html';

const fed = parseFederation(readFileSync(new URL('../../../federation.yaml', import.meta.url), 'utf8'));

describe('the page', () => {
  it('counts each register status alongside the directory listings', () => {
    const html = page(fed, [], 'https://federation.example', 3);
    expect(html).toContain(`${fed.towns.length + 3} towns`);
    for (const status of ['live', 'demo', 'retired']) {
      expect(html).toContain(`${fed.towns.filter((t) => t.status === status).length} ${status}`);
    }
    expect(html).toContain('3 listed by their own key');
  });
});
