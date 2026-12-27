import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { verifyMessage } from 'viem';
import { canonical, catalogDocument, checkServed } from './catalog.mjs';

const FIX = JSON.parse(readFileSync(new URL('../../apps/catalog/test/fixtures/person-steward.json', import.meta.url), 'utf8'));
const A = { context: 'agentic-trust', archetype: 'person-steward', version: '1.0.0' };

describe('the standard catalog', () => {
  it('takes a served definition that hashes to its digest and its pin', () => {
    expect(checkServed(A, FIX, FIX.digest)).toMatchObject({ ...A, digest: FIX.digest });
  });
  it('refuses one served under the wrong digest, or not the pinned one', () => {
    expect(() => checkServed(A, { ...FIX, digest: '0x' + '0'.repeat(64) })).toThrow('hashes to');
    expect(() => checkServed(A, FIX, '0x' + '1'.repeat(64))).toThrow('not the pinned');
    expect(() => checkServed(A, { ...FIX, definition: { ...FIX.definition, extra: 1 } })).toThrow('hashes to');
  });
  it('the index is signed over its canonical form, so a consumer recovers the catalog key', async () => {
    const account = privateKeyToAccount(generatePrivateKey());
    const doc = catalogDocument([checkServed(A, FIX)], '2026-12-20T00:00:00Z');
    const signature = await account.signMessage({ message: canonical(doc) });
    expect(await verifyMessage({ address: account.address, message: canonical(doc), signature })).toBe(true);
    expect(await verifyMessage({ address: account.address, message: canonical({ ...doc, entries: [] }), signature })).toBe(false);
  });
});
