// The restated standing-approval typed data must equal the harness's, digest for digest. The expected values were produced by
// `@agenticprimitives/harness` (0.0.0-alpha.34) `standingApprovalFor` / `standingApprovalDigest` over this same wire.
import { describe, expect, it } from 'vitest';
import type { StandingWireV1 } from '@agenticprimitives/delegation';
import { standingApprovalDigest, standingApprovalFor } from './standing-approval.mts';

const wire = {
  ref: `0x${'ab'.repeat(32)}`, chainId: 34348, capability: 'treasury.payment.execute',
  requirement: { limits: { payee: `0x${'CD'.repeat(20)}`, asset: `0x${'ef'.repeat(20)}`, maxAmount: '5000000' }, validUntil: 1900000000 },
} as unknown as StandingWireV1;
const approver = `0x${'12'.repeat(20)}`;

describe('her standing approval of a standing wire', () => {
  it('builds the body the harness builds: the wire\'s own act, bounds, chain and expiry', () => {
    expect(standingApprovalFor(wire, approver)).toEqual({
      type: 'ap.standing-approval.v1', chainId: 34348, wireRef: `0x${'ab'.repeat(32)}`, capability: 'treasury.payment.execute',
      payee: `0x${'cd'.repeat(20)}`, asset: `0x${'ef'.repeat(20)}`, maxAmount: '5000000', validUntil: 1900000000, approver,
    });
  });
  it('digests to the harness\'s value (known answer)', () => {
    expect(standingApprovalDigest(standingApprovalFor(wire, approver))).toBe('0xeaf36657a7201e890cd1b8a4171f641b7248e960ccbff769760f47f2191c9806');
  });
  it('a different wire, cap, payee, chain or approver is a different digest (it binds what she saw)', () => {
    const base = standingApprovalDigest(standingApprovalFor(wire, approver));
    const w = (patch: object) => ({ ...wire, ...patch }) as unknown as StandingWireV1;
    expect(standingApprovalDigest(standingApprovalFor(w({ ref: `0x${'ac'.repeat(32)}` }), approver))).not.toBe(base);
    expect(standingApprovalDigest(standingApprovalFor(w({ chainId: 1 }), approver))).not.toBe(base);
    expect(standingApprovalDigest(standingApprovalFor(w({ requirement: { ...wire.requirement, limits: { ...wire.requirement.limits, maxAmount: '5000001' } } }), approver))).not.toBe(base);
    expect(standingApprovalDigest(standingApprovalFor(wire, `0x${'13'.repeat(20)}`))).not.toBe(base);
  });
});
