// The door classifies the signer before it asks anyone (spec 448 §0, review M-3): an EIP-7702 designator is judged by ECDSA
// only, any other account through the universal validator. Driven through Ring 0's real `verifyRequestProof` with the
// door's real check and a real signed proof digest; only the chain is a stand-in.
import { describe, expect, it } from 'vitest';
import { hashMessage, recoverAddress, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { requestProofDigest, sha256Of, verifyRequestProof, type AgenticRequestProofClaims } from '@agenticprimitives/admission';
import { accountAddressOfKeyId, proofKeyId } from '../src/proof-key';
import { verifyAccountSignature, type AccountSignatureClient } from '../src/account-signature';

const who = privateKeyToAccount(('0x' + '11'.repeat(32)) as Hex);
const stranger = privateKeyToAccount(('0x' + '22'.repeat(32)) as Hex);
const ORIGIN = 'https://door.example';
const agent = `eip155:34348:${who.address}`;
const VALIDATOR = ('0x' + '0f'.repeat(20)) as Hex;
const DESIGNATOR = ('0xef0100' + 'ab'.repeat(20)) as Hex;
const CONTRACT = '0x60806040' as Hex;

async function proofBy(signer: typeof who) {
  const now = Math.floor(Date.now() / 1000);
  const body = new Uint8Array();
  const claims = {
    schemaVersion: '1', principalAgentId: agent, actingAgentId: agent, runtimeId: 'urn:ap:runtime:test', sessionKeyId: who.address, delegationRefs: [],
    audience: ORIGIN, issuedAt: now - 5, expiresAt: now + 100, replayId: `r-${Math.random()}`,
    http: { method: 'POST', authority: 'door.example', pathAndQuery: '/federation/knock', bodySha256: await sha256Of(body) },
    a2a: { protocolVersion: '1.0', protocolBinding: 'HTTP+JSON', operation: 'SendMessage' },
  } as unknown as AgenticRequestProofClaims;
  return { claims, body, signature: await signer.signMessage({ message: await requestProofDigest(claims) }) };
}
/** The door's own wiring of the check (as `admit` builds it), over a stand-in chain. */
const verify = async (p: Awaited<ReturnType<typeof proofBy>>, pub: AccountSignatureClient) =>
  verifyRequestProof({
    claims: p.claims, signature: p.signature, observed: { method: 'POST', authority: 'door.example', pathAndQuery: '/federation/knock', rawBody: p.body },
    expectedAudience: ORIGIN, keyId: proofKeyId(p.claims),
    verifySignature: ({ keyId, digest, signature }) => verifyAccountSignature({ pub, validator: VALIDATOR }, { account: accountAddressOfKeyId(keyId) as Hex, hash: hashMessage(digest), signature: signature as Hex }),
    replayStore: { consume: async () => 'CONSUMED' } as never, replayNamespace: 'urn:ap:boundary:test',
  });
/** A validator that says yes to everything: what a designator's attached code (or a hostile contract) can be made to say. */
const yesMan = (code: Hex | undefined, log: string[] = []): AccountSignatureClient => ({ getCode: async () => code, readContract: async () => { log.push('validator'); return true; } });

describe('the door classifies the signer before it asks anyone', () => {
  it('an EIP-7702 designator signer is judged by ECDSA only: its own signature verifies and the validator is never asked', async () => {
    const log: string[] = [];
    expect((await verify(await proofBy(who), yesMan(DESIGNATOR, log))).ok).toBe(true);
    expect(log).toEqual([]);
  });

  it('twin: a designator whose attached code would say yes does not rescue another key\'s signature', async () => {
    const log: string[] = [];
    expect((await verify(await proofBy(stranger), yesMan(DESIGNATOR, log))).ok).toBe(false);
    expect(log).toEqual([]);
  });

  it('an EOA or a contract account goes through the validator, as before', async () => {
    for (const code of [undefined, CONTRACT]) {
      const log: string[] = [];
      expect((await verify(await proofBy(stranger), yesMan(code, log))).ok).toBe(true);
      expect(log).toEqual(['validator']);
      const real: AccountSignatureClient = { getCode: async () => code, readContract: async ({ args }) => (await recoverAddress({ hash: args[1], signature: args[2] })).toLowerCase() === args[0].toLowerCase() };
      expect((await verify(await proofBy(who), real)).ok).toBe(true);
      expect((await verify(await proofBy(stranger), real)).ok).toBe(false);
    }
  });

  it('a code read that fails is no voice: refused, never accepted', async () => {
    const r = await verify(await proofBy(who), { getCode: async () => { throw new Error('rpc down'); }, readContract: async () => true });
    expect(r.ok).toBe(false);
  });

  it('a validator read that fails is refused', async () => {
    const r = await verify(await proofBy(who), { getCode: async () => undefined, readContract: async () => { throw new Error('rpc down'); } });
    expect(r.ok).toBe(false);
  });
});
