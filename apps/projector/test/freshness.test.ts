import { describe, expect, it } from 'vitest';
import { judgeFreshness, type RowAge } from '../src/freshness.js';

const NOW = 1_800_000_000;
const o = { now: NOW, windowSeconds: 86_400, marginSeconds: 10_800 };
const row = (over: Partial<RowAge>): RowAge => ({ kind: 'issuer', id: 'x', anchoredAt: NOW - 3600, sequence: 4, refreshedBy: 'the scheduled projector', ...over });

describe('judgeFreshness', () => {
  it('is healthy while more than the margin is left', () => {
    const [j] = judgeFreshness([row({})], o);
    expect(j!.healthy).toBe(true);
    expect(j!.staleInSeconds).toBe(86_400 - 3600);
  });

  it('goes unhealthy BEFORE the window lapses, once inside the margin (21h old of 24h with a 3h margin)', () => {
    const [j] = judgeFreshness([row({ anchoredAt: NOW - 21 * 3600 - 1, refreshedBy: 'an operator (file ledger — nothing schedules it)' })], o);
    expect(j!.healthy).toBe(false);
    expect(j!.staleInSeconds).toBeGreaterThan(0);
    expect(j!.why).toMatch(/before a verifier refuses it; refreshed by an operator/);
  });

  it('is unhealthy and says so when the window has lapsed (the 2026-12-03 case: 24.6h)', () => {
    const [j] = judgeFreshness([row({ id: 'imbnet-membership-issuer', anchoredAt: NOW - Math.round(24.6 * 3600) })], o);
    expect(j!.healthy).toBe(false);
    expect(j!.why).toMatch(/imbnet-membership-issuer.*a verifier already refuses it/);
  });

  it('a row that was never anchored is unhealthy, not "fresh"', () => {
    const [j] = judgeFreshness([row({ anchoredAt: null, sequence: 0 })], o);
    expect(j!.healthy).toBe(false);
    expect(j!.ageSeconds).toBeNull();
  });

  it('judges every row independently: one stale issuer does not hide behind fresh estates', () => {
    const js = judgeFreshness([row({ kind: 'estate', id: 'a' }), row({ id: 'b', anchoredAt: NOW - 30 * 3600 })], o);
    expect(js.map((j) => j.healthy)).toEqual([true, false]);
  });
});
