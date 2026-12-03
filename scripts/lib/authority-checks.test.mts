// The operator gates' chain-side checks, driven through Ring 0's real `authorizeMethodDelegation` over a real, signed
// delegation built with the real caveat builders. Only the chain is a stand-in (a client that answers as the
// DelegationManager and the universal validator would for an EOA delegator: revocation by a flag, the signature by ECDSA).
import { describe, expect, it } from 'vitest';
import { hashMessage, recoverAddress, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { ROOT_AUTHORITY, authorizeMethodDelegation, buildMethodAuthorityCaveats, hashDelegation, methodSelector, type Delegation } from '@agenticprimitives/delegation';
import { classifiedIsValidSig, observedMandateChecks } from './authority-checks.mts';

const CHAIN_ID = 34348;
const addr = (b: string) => (`0x${b.repeat(20)}`) as Address;
const DM = addr('0d'); const USV = addr('0f');
const ENFORCERS = { delegationManager: DM, timestamp: addr('01'), value: addr('02'), allowedTargets: addr('03'), allowedMethods: addr('04') };
const holder = privateKeyToAccount(('0x' + '11'.repeat(32)) as Hex);
const stranger = privateKeyToAccount(('0x' + '22'.repeat(32)) as Hex);
const delegate = addr('aa'); const target = holder.address; // the method is called on the delegator's own account
const NOW = Math.floor(Date.now() / 1000);

async function signedDelegation(by: typeof holder): Promise<Delegation> {
  const d: Delegation = {
    delegator: holder.address, delegate, authority: ROOT_AUTHORITY, salt: 7n, signature: '0x',
    caveats: buildMethodAuthorityCaveats({ target, method: 'harness.ask', enforcers: ENFORCERS, window: { validAfter: NOW - 60, validUntil: NOW + 3600 } }),
  };
  d.signature = await by.signMessage({ message: { raw: hashDelegation(d, CHAIN_ID, DM) } });
  return d;
}

/** The chain as a client sees it: a block, the account's code, the DelegationManager's revocation flag, the validator. */
function chain(opts: { revoked?: boolean; code?: Hex; down?: boolean } = {}) {
  const reads: string[] = [];
  const client = {
    getBlock: async () => { if (opts.down) throw new Error('rpc down'); return { number: 100n, hash: ('0x' + 'ab'.repeat(32)) as Hex }; },
    getCode: async () => { if (opts.down) throw new Error('rpc down'); return opts.code; },
    readContract: async (a: { functionName: string; args: readonly unknown[] }) => {
      if (opts.down) throw new Error('rpc down');
      reads.push(a.functionName);
      if (a.functionName === 'isRevoked') return opts.revoked === true;
      if (a.functionName === 'isValidSig') { const [who, hash, sig] = a.args as [Address, Hex, Hex]; return (await recoverAddress({ hash, signature: sig })).toLowerCase() === who.toLowerCase(); }
      throw new Error(`unexpected read ${a.functionName}`);
    },
  };
  return { client, reads, checks: observedMandateChecks({ chainId: CHAIN_ID, rpcUrl: 'http://rpc.invalid', delegationManager: DM, universalSignatureValidator: USV, client: client as never }) };
}
const authorize = (d: Delegation, checks: unknown) => authorizeMethodDelegation({ delegation: d, delegate, target, selector: methodSelector('harness.ask'), enforcers: ENFORCERS, checks: checks as never, now: NOW });

describe('mandateChecks: answers carry the chain read they rested on', () => {
  it('a live delegation signed by its delegator is authorized, and the decision cites both reads', async () => {
    const { checks, reads } = chain();
    const r = await authorize(await signedDelegation(holder), checks);
    expect(r, JSON.stringify(r, (_k, v) => (typeof v === 'bigint' ? String(v) : v))).toMatchObject({ ok: true });
    expect(r.observations.map((o) => o.kind).sort()).toEqual(['revocation', 'signature']);
    expect(r.observations.every((o) => BigInt(o.blockNumber) === 100n)).toBe(true);
    expect(reads).toContain('isRevoked');
  });

  it('twin: a revoked delegation is refused', async () => {
    const { checks } = chain({ revoked: true });
    expect((await authorize(await signedDelegation(holder), checks)).ok).toBe(false);
  });

  it('twin: a delegation signed by another key is refused', async () => {
    const { checks } = chain();
    expect((await authorize(await signedDelegation(stranger), checks)).ok).toBe(false);
  });

  it('twin: an unreachable chain is a refusal, never an answer', async () => {
    const { checks } = chain({ down: true });
    expect((await authorize(await signedDelegation(holder), checks)).ok).toBe(false);
  });

  it('twin: the pre-wave boolean checks are no longer accepted (they read as revoked / unverified)', async () => {
    const old = { isRevoked: async () => false, verifySignature: async () => true, delegationDigest: (d: Delegation) => hashDelegation(d, CHAIN_ID, DM) };
    expect((await authorize(await signedDelegation(holder), old)).ok).toBe(false);
  });
});

describe('classifiedIsValidSig: the account is judged by what its address is', () => {
  const DESIGNATOR = ('0xef0100' + 'ab'.repeat(20)) as Hex;
  const hash = ('0x' + '5a'.repeat(32)) as Hex;
  it('an EIP-7702 designator is judged by ECDSA only; its attached code is never asked', async () => {
    let asked = 0;
    const pub = { getCode: async () => DESIGNATOR, readContract: async () => { asked += 1; return '0x1626ba7e'; } } as never;
    const sig = await holder.signMessage({ message: { raw: hash } });
    expect(await classifiedIsValidSig(pub)(holder.address, hashMessage({ raw: hash }), sig)).toBe(true);
    expect(await classifiedIsValidSig(pub)(holder.address, hashMessage({ raw: hash }), await stranger.signMessage({ message: { raw: hash } }))).toBe(false);
    expect(asked).toBe(0);
  });
});
