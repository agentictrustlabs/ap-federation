// A company door's register row and its pap-door Worker agree on listing (audit P10-federation-4, round 2). An invitation-only
// row has `poppy: null`, so the row is matched to its Worker by the door's own service agent (`doorAgent` ↔ DOOR_AGENT), an
// identifier that exists whether or not the door publishes a document. Runs the real `check:federation` against a scratch copy.
import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const repo = new URL('../../../', import.meta.url).pathname;
const yaml = readFileSync(join(repo, 'federation.yaml'), 'utf8');
const toml = readFileSync(join(repo, 'apps/pap-door/wrangler.toml'), 'utf8');
const LIGONIER_POPPY = /poppy: https:\/\/ligonier-door\.ap-federation\.faithnet\.io\/\.well-known\/poppy\.json/;

function check(y: string, t: string) {
  const root = mkdtempSync(join(tmpdir(), 'check-fed-'));
  mkdirSync(join(root, 'apps/pap-door'), { recursive: true });
  writeFileSync(join(root, 'federation.yaml'), y); writeFileSync(join(root, 'apps/pap-door/wrangler.toml'), t);
  return spawnSync(join(repo, 'node_modules/.bin/tsx'), [join(repo, 'scripts/check-federation.mts')], { cwd: root, encoding: 'utf8' });
}

describe('check:federation — register rows and pap-door Workers agree (audit P10-federation-4)', () => {
  it('the register as committed passes', () => { const r = check(yaml, toml); expect(r.status, r.stderr).toBe(0); });

  it('a row that says invitation-only over a Worker that lists publicly is refused, though the row has no poppy URL', () => {
    expect(yaml).toMatch(LIGONIER_POPPY);
    const y = yaml.replace(LIGONIER_POPPY, 'poppy: null').replace(/(doorAgent: "0xa8faCe68E4177EF9E16CFf80E8356FaA88287407".*\n\s+)requiresInvitation: false/, '$1requiresInvitation: true');
    expect(y).toMatch(/requiresInvitation: true/);
    const r = check(y, toml);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/LISTING is "public"/);
  });

  it('a row whose Worker went private while the row still lists publicly is refused', () => {
    const r = check(yaml, toml.replace(/(\[env\.ligonier\.vars\][\s\S]*?)LISTING = "public"/, '$1LISTING = "none"'));
    expect(r.status).not.toBe(0);
  });

  it('a door row that names no door agent cannot be checked against any Worker, and is refused', () => {
    const r = check(yaml.replace(/\s+doorAgent: "0xa8faCe68E4177EF9E16CFf80E8356FaA88287407"[^\n]*/, ''), toml);
    expect(r.status).not.toBe(0);
  });
});
