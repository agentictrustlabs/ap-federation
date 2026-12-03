// The door verifies a request proof under the acting agent's CAIP-10 id AS THE CLAIMS SPELL IT (Ring 0 admission
// alpha.23 compares key ids exactly). Twin: the lower-cased address the door used to pass is refused when the caller's
// claims carry a checksum-cased address.
import { describe, expect, it } from 'vitest';
import { privateKeyToAccount } from 'viem/accounts';
import { hashMessage } from 'viem';
import { requestProofDigest, verifyRequestProof, type AgenticRequestProofClaims } from '@agenticprimitives/admission';
import { accountAddressOfKeyId, configuredValidator, proofKeyId } from '../src/proof-key';
import { verifyAccountSignature } from '../src/account-signature';

const who = privateKeyToAccount(('0x' + '11'.repeat(32)) as `0x${string}`);
const ORIGIN = 'https://door.example';
const nowSec = Math.floor(Date.now() / 1000);
const agent = `eip155:34348:${who.address}`; // checksum-cased on purpose
const claims = {
  schemaVersion: '1', principalAgentId: agent, actingAgentId: agent, runtimeId: 'urn:ap:runtime:test', sessionKeyId: who.address, delegationRefs: [],
  audience: ORIGIN, issuedAt: nowSec - 5, expiresAt: nowSec + 100, replayId: 'r-1',
  http: { method: 'POST', authority: 'door.example', pathAndQuery: '/federation/knock', bodySha256: '' },
  a2a: { protocolVersion: '1.0', protocolBinding: 'HTTP+JSON', operation: 'SendMessage' },
} as unknown as AgenticRequestProofClaims;

const VALIDATOR = ('0x' + '0f'.repeat(20)) as `0x${string}`;
// A chain where the signer is an EOA: no code, and the validator recovers the signer (what it answers for an EOA).
const EOA_CHAIN = { getCode: async () => undefined, readContract: async ({ args }: { args: readonly [`0x${string}`, `0x${string}`, `0x${string}`] }) => (await (await import('viem')).recoverAddress({ hash: args[1], signature: args[2] })).toLowerCase() === args[0].toLowerCase() };

const run = async (keyId: string) => {
  const body = new Uint8Array();
  const { sha256Of } = await import('@agenticprimitives/admission');
  const c = { ...claims, http: { ...claims.http, bodySha256: await sha256Of(body) } } as AgenticRequestProofClaims;
  const signature = await who.signMessage({ message: await requestProofDigest(c) });
  return verifyRequestProof({
    claims: c, signature, observed: { method: 'POST', authority: 'door.example', pathAndQuery: '/federation/knock', rawBody: body }, expectedAudience: ORIGIN,
    // The door's own check, over an EOA signer (no code): the universal validator answers, here by ECDSA as the real one does for an EOA.
    verifySignature: ({ keyId: k, digest, signature: sg }) => verifyAccountSignature({ pub: EOA_CHAIN, validator: VALIDATOR }, { account: accountAddressOfKeyId(k) as `0x${string}`, hash: hashMessage(digest), signature: sg as `0x${string}` }),
    keyId, replayStore: { consume: async () => 'CONSUMED' } as never, replayNamespace: 'urn:ap:boundary:test',
  });
};

describe('the door presents the proof key exactly as the claims spell it', () => {
  it('a checksum-cased claim verifies under its CAIP-10 id', async () => {
    const r = await run(proofKeyId(claims));
    expect(r.ok).toBe(true);
  });
  it('twin: the lower-cased address the door used to pass is no longer named by the proof', async () => {
    const r = await run(who.address.toLowerCase());
    expect(r.ok).toBe(false);
  });
  it('reads the address back out of a CAIP-10 id, and out of a bare one', () => {
    expect(accountAddressOfKeyId(agent)).toBe(who.address);
    expect(accountAddressOfKeyId(who.address)).toBe(who.address);
    expect(accountAddressOfKeyId('not-an-account')).toBeNull();
  });
});

describe('the door has no default validator', () => {
  it('an unset, empty, zero or malformed UNIVERSAL_SIGNATURE_VALIDATOR is not a validator (twin of a stale top-level var)', () => {
    for (const v of [undefined, '', '   ', '0x', '0x' + '0'.repeat(40), 'not-an-address', 42]) expect(configuredValidator(v)).toBeNull();
    expect(configuredValidator('0x0B4B34b21a4E396489344cDFEe1d15F3EDE7AE4E')).toBe('0x0B4B34b21a4E396489344cDFEe1d15F3EDE7AE4E');
  });
});
