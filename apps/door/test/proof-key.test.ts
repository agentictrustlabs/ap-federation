// The door verifies a request proof under the acting agent's CAIP-10 id AS THE CLAIMS SPELL IT (Ring 0 admission
// alpha.23 compares key ids exactly). Twin: the lower-cased address the door used to pass is refused when the caller's
// claims carry a checksum-cased address.
import { describe, expect, it } from 'vitest';
import { privateKeyToAccount } from 'viem/accounts';
import { hashMessage } from 'viem';
import { requestProofDigest, verifyRequestProof, type AgenticRequestProofClaims } from '@agenticprimitives/admission';
import { accountAddressOfKeyId, configuredValidator, proofKeyId } from '../src/proof-key';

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

const run = async (keyId: string) => {
  const body = new Uint8Array();
  const { sha256Of } = await import('@agenticprimitives/admission');
  const c = { ...claims, http: { ...claims.http, bodySha256: await sha256Of(body) } } as AgenticRequestProofClaims;
  const signature = await who.signMessage({ message: await requestProofDigest(c) });
  return verifyRequestProof({
    claims: c, signature, observed: { method: 'POST', authority: 'door.example', pathAndQuery: '/federation/knock', rawBody: body }, expectedAudience: ORIGIN,
    verifySignature: async ({ keyId: k, digest, signature: s }) => { const a = accountAddressOfKeyId(k); return !!a && a.toLowerCase() === who.address.toLowerCase() && (await import('viem')).recoverAddress({ hash: hashMessage(digest), signature: s as `0x${string}` }).then((r) => r.toLowerCase() === a.toLowerCase()); },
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
