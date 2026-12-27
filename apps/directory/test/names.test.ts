import { describe, it, expect, beforeEach } from 'vitest';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import { canonical } from '../src/signed';
import { HOLD_DAYS, HOLDS_PER_DAY, holdName, holdsPerDay, mayListTown, nameStatus, takeEstate, takeTown } from '../src/names';

const SITE = 'https://directory.example';
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
function key() {
  const priv = secp256k1.utils.randomPrivateKey();
  const address = '0x' + hex(keccak_256(secp256k1.getPublicKey(priv, false).slice(1)).slice(-20));
  const sign = (value: unknown) => {
    const msg = new TextEncoder().encode(canonical(value));
    const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${msg.length}`);
    const all = new Uint8Array(prefix.length + msg.length); all.set(prefix); all.set(msg, prefix.length);
    const s = secp256k1.sign(keccak_256(all), priv);
    return '0x' + hex(s.toCompactRawBytes()) + (27 + s.recovery).toString(16);
  };
  return { address, sign };
}
// A KV that honours `expiration` against a clock the test moves.
let clock = Date.parse('2026-12-20T12:00:00Z');
function kv(): KVNamespace {
  const m = new Map<string, { v: string; exp?: number }>();
  const live = (k: string) => { const e = m.get(k); if (e?.exp && e.exp * 1000 <= clock) { m.delete(k); return undefined; } return e; };
  return {
    get: async (k: string, t?: string) => { const e = live(k); return e == null ? null : t === 'json' ? JSON.parse(e.v) : e.v; },
    put: async (k: string, v: string, o?: { expiration?: number }) => { m.set(k, { v, exp: o?.expiration }); },
    list: async () => ({ keys: [], list_complete: true }),
  } as unknown as KVNamespace;
}
const reg = { towns: [{ id: 'faithchain' }], estates: [{ id: 'faithnet' }] };
let env: { TOWNS: KVNamespace };
beforeEach(() => { clock = Date.parse('2026-12-20T12:00:00Z'); env = { TOWNS: kv() }; });
const holdBy = (k: ReturnType<typeof key>, name: string, kind: 'town' | 'estate', town?: string) => {
  const hold = { type: 'ap.name-hold.v1', name, kind, ...(town ? { town } : {}), site: SITE, at: new Date(clock).toISOString() };
  return { hold, signature: k.sign(hold), signer: k.address };
};
const hold = (k: ReturnType<typeof key>, name: string, kind: 'town' | 'estate', town?: string, from = '') => holdName(env, reg, name, holdBy(k, name, kind, town), [SITE], clock, from);

describe('one namespace for towns and estates, first come', () => {
  it('the register, reserved words and bad names are not free', async () => {
    expect((await nameStatus(env, reg, 'faithchain', clock)).state).toBe('taken');
    expect((await nameStatus(env, reg, 'faithnet', clock)).state).toBe('taken');
    expect((await nameStatus(env, reg, 'admin', clock)).state).toBe('taken');
    expect((await nameStatus(env, reg, 'Bad_Name', clock)).state).toBe('invalid');
    expect((await nameStatus(env, reg, 'river-town', clock)).state).toBe('free');
  });

  it('a key holds a free name for 14 days; another key cannot; the holder does not extend it', async () => {
    const a = key(); const b = key();
    const r = await hold(a, 'river-town', 'town');
    expect(r.status).toBe(201);
    expect((r.body as any).expires).toBe(new Date(clock + HOLD_DAYS * 86_400_000).toISOString());
    expect((await hold(b, 'river-town', 'town')).status).toBe(409);
    clock += 86_400_000;
    const again = await hold(a, 'river-town', 'town');
    expect(again.status).toBe(200);
    expect((again.body as any).expires).toBe((r.body as any).expires);
  });

  it('a hold runs out after 14 days; the same key cannot hold it again for 14 more, another key can', async () => {
    const a = key(); const b = key();
    await hold(a, 'river-town', 'town');
    clock += (HOLD_DAYS + 1) * 86_400_000;
    expect((await nameStatus(env, reg, 'river-town', clock)).state).toBe('free');
    const mine = await hold(a, 'river-town', 'town');
    expect(mine.status).toBe(409);
    expect((mine.body as any).canHoldAgainAfter).toBeTruthy();
    expect((await hold(b, 'river-town', 'town')).status).toBe(201);
  });

  it('a hold must be signed by its signer, fresh, and for this directory', async () => {
    const a = key(); const b = key();
    const body = holdBy(a, 'river-town', 'town');
    expect((await holdName(env, reg, 'river-town', { ...body, signer: b.address }, [SITE], clock)).status).toBe(401);
    expect((await holdName(env, reg, 'river-town', body, ['https://other.example'], clock)).status).toBe(400);
    expect((await holdName(env, reg, 'river-town', body, [SITE], clock + 3_600_000)).status).toBe(400);
    expect((await holdName(env, reg, 'river-town', holdBy(a, 'river-town', 'estate'), [SITE], clock)).status).toBe(400);
  });

  it(`one sender holds at most ${HOLDS_PER_DAY} names a day`, async () => {
    const a = key();
    for (let i = 0; i < HOLDS_PER_DAY; i++) expect((await hold(a, `name-${i}x`, 'town', undefined, '203.0.113.9')).status).toBe(201);
    expect((await hold(a, 'one-more', 'town', undefined, '203.0.113.9')).status).toBe(429);
    expect((await hold(a, 'one-more', 'town', undefined, '198.51.100.1')).status).toBe(201);
    clock += 86_400_000;
    expect((await hold(a, 'next-day', 'town', undefined, '203.0.113.9')).status).toBe(201);
  });

  it('a town is listed by the key that holds its name, and then the name is taken for good', async () => {
    const a = key(); const b = key();
    await hold(a, 'river-town', 'town');
    expect(await mayListTown(env, reg, 'river-town', b.address, clock)).toMatch(/held/);
    expect(await mayListTown(env, reg, 'river-town', a.address, clock)).toBeNull();
    await takeTown(env, 'river-town', a.address, clock);
    clock += 400 * 86_400_000;
    expect(await nameStatus(env, reg, 'river-town', clock)).toMatchObject({ state: 'taken', kind: 'town', holder: a.address.toLowerCase() });
    expect((await hold(b, 'river-town', 'estate', 'other-town')).status).toBe(409);
  });

  it('an estate its town lists is taken in that town; a name held for something else is not overwritten', async () => {
    const a = key();
    expect(await takeEstate(env, reg, 'river-faith', 'river-town', clock)).toBe('taken');
    expect(await takeEstate(env, reg, 'river-faith', 'river-town', clock)).toBe('already');
    expect(await takeEstate(env, reg, 'river-faith', 'other-town', clock)).toBe('conflict');
    await hold(a, 'held-elsewhere', 'estate', 'other-town');
    expect(await takeEstate(env, reg, 'held-elsewhere', 'river-town', clock)).toBe('conflict');
    expect(await takeEstate(env, reg, 'held-elsewhere', 'other-town', clock)).toBe('taken');
    expect(await nameStatus(env, reg, 'held-elsewhere', clock)).toMatchObject({ state: 'taken', kind: 'estate', town: 'other-town', holder: a.address.toLowerCase() });
  });
});

describe('the daily hold limit is a setting', () => {
  it('reads HOLDS_PER_DAY, and falls back to the default for anything that is not a positive whole number', () => {
    expect(holdsPerDay({ HOLDS_PER_DAY: '50' })).toBe(50);
    expect(holdsPerDay({})).toBe(HOLDS_PER_DAY);
    expect(holdsPerDay({ HOLDS_PER_DAY: '0' })).toBe(HOLDS_PER_DAY);
    expect(holdsPerDay({ HOLDS_PER_DAY: 'lots' })).toBe(HOLDS_PER_DAY);
  });
});
