// The verifying keys are the zero-knowledge check's root of trust (audit P10-federation-11): the fetch helper keeps or writes a
// verifying key only when keys.sha256 pins it and the digest matches. Runs the real script against a scratch tree.
import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

function tree(pins: Record<string, string>, present: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'openac-pins-'));
  mkdirSync(join(root, 'scripts')); mkdirSync(join(root, 'apps/door/verifier/keys'), { recursive: true });
  copyFileSync(new URL('../../../scripts/fetch-openac-keys.sh', import.meta.url), join(root, 'scripts/fetch-openac-keys.sh'));
  writeFileSync(join(root, 'apps/door/verifier/keys.sha256'), Object.entries(pins).map(([n, d]) => `${d}  ${n}\n`).join(''));
  for (const [n, body] of Object.entries(present)) writeFileSync(join(root, 'apps/door/verifier/keys', n), body);
  return spawnSync('sh', [join(root, 'scripts/fetch-openac-keys.sh')], { encoding: 'utf8', env: { ...process.env, OPENAC_KEYS_BASE_URL: 'file:///nonexistent', OPENAC_KEYS_DIR: join(root, 'proving') } });
}
const sha = (s: string) => createHash('sha256').update(s).digest('hex');

describe('fetch-openac-keys.sh pins (audit P10-federation-11)', () => {
  it('keeps verifying keys whose digests match their pins', () => {
    const r = tree({ '1k_prepare_verifying.key': sha('p'), '1k_show_verifying.key': sha('s') }, { '1k_prepare_verifying.key': 'p', '1k_show_verifying.key': 's' });
    expect(r.status, r.stderr).toBe(0);
  });
  it('refuses a verifying key that has no pin at all', () => {
    const r = tree({ '1k_prepare_verifying.key': sha('p') }, { '1k_prepare_verifying.key': 'p', '1k_show_verifying.key': 'anything' });
    expect(r.status).not.toBe(0);
  });
  it('refuses a verifying key whose digest does not match', () => {
    const r = tree({ '1k_prepare_verifying.key': sha('p'), '1k_show_verifying.key': sha('s') }, { '1k_prepare_verifying.key': 'p', '1k_show_verifying.key': 'tampered' });
    expect(r.status).not.toBe(0);
  });
});
