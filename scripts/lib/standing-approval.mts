// HER STANDING APPROVAL OF A STANDING WIRE (spec 397 §11 x spec 448 rule 6, aims-w2 M-1).
//
// A standing wire is signed by the ROOT of its chain (her treasury, for a payment) and a root is never its own second party,
// so the wire alone never discharges the second-party approval a payment carries. What discharges it is her PERSON's signed
// `ap.standing-approval.v1` of that wire: it names the wire's reference, restates its payee / asset / cap and its expiry, and
// is signed by a steward of the treasury who is not the treasury. The runtime asks her for it ONCE (a `prompt`), keeps it in
// her vault, and no later payment under the wire asks again.
//
// The ONE definition is the harness's (`@agenticprimitives/harness` standing-approval, EIP-712, chain-bound). This repo does not
// depend on the harness package, so the typed data is restated here field for field and `standing-approval.test.mts` holds it to
// a digest the harness produced (a known answer). This file only BUILDS the body and its digest; the signature is her own, made
// by her Home's persona-sign, and the runtime verifies it on chain against her account - nothing here authorizes anything.
import { hashTypedData, keccak256, toBytes, zeroAddress, type Hex } from 'viem';
import type { StandingWireV1 } from '@agenticprimitives/delegation';

export const STANDING_APPROVAL_TYPE = 'ap.standing-approval.v1' as const;
export interface StandingApprovalBodyV1 {
  type: typeof STANDING_APPROVAL_TYPE; chainId: number; wireRef: string; capability: string;
  payee?: string; asset?: string; maxAmount?: string; bounds?: Record<string, string[]>; validUntil: number; approver: string;
}
export interface StandingApprovalV1 extends StandingApprovalBodyV1 { signature: string }

const TYPES = {
  StandingApproval: [
    { name: 'wireRef', type: 'bytes32' }, { name: 'capability', type: 'string' }, { name: 'payee', type: 'address' },
    { name: 'asset', type: 'address' }, { name: 'maxAmount', type: 'uint256' }, { name: 'boundsDigest', type: 'bytes32' },
    { name: 'validUntil', type: 'uint64' }, { name: 'approver', type: 'address' },
  ],
} as const;
const lc = (s: unknown) => String(s ?? '').toLowerCase();
function canonicalBounds(b: Record<string, string[]> | undefined): Record<string, string[]> | undefined {
  if (!b) return undefined;
  const out: Record<string, string[]> = {};
  for (const k of Object.keys(b).sort()) out[k] = [...new Set((b[k] ?? []).map(lc))].sort();
  return Object.keys(out).length ? out : undefined;
}

/** The digest she signs. */
export function standingApprovalDigest(b: StandingApprovalBodyV1): Hex {
  const bounds = canonicalBounds(b.bounds);
  return hashTypedData({
    domain: { name: 'AgenticPrimitives StandingApproval', version: '1', chainId: b.chainId }, types: TYPES, primaryType: 'StandingApproval',
    message: {
      wireRef: lc(b.wireRef) as Hex, capability: b.capability,
      payee: (b.payee ? lc(b.payee) : zeroAddress) as Hex, asset: (b.asset ? lc(b.asset) : zeroAddress) as Hex,
      maxAmount: BigInt(b.maxAmount ?? '0'),
      boundsDigest: bounds ? keccak256(toBytes(JSON.stringify(bounds))) : (`0x${'00'.repeat(32)}` as Hex),
      validUntil: BigInt(b.validUntil), approver: lc(b.approver) as Hex,
    },
  });
}

/** The body she signs for a standing wire: its own act, its payment bounds, its chain and its expiry - never wider. */
export function standingApprovalFor(standing: StandingWireV1, approver: string): StandingApprovalBodyV1 {
  const limits = (standing.requirement.limits ?? {}) as { payee?: string; asset?: string; maxAmount?: string | bigint };
  return {
    type: STANDING_APPROVAL_TYPE, chainId: standing.chainId, wireRef: lc(standing.ref), capability: standing.capability,
    ...(limits.payee !== undefined ? { payee: lc(limits.payee), asset: lc(limits.asset), maxAmount: String(limits.maxAmount) } : {}),
    validUntil: standing.requirement.validUntil, approver: lc(approver),
  };
}
