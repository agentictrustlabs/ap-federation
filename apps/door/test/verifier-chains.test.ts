// The chain table the verifier reads a trusted issuer's facet with (audit P10-federation-10): built from the issuers THIS door
// trusts only, one contract set per chain, no endpoint borrowed from another chain.
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { acceptedIssuers, credentialVerify, verifierChains, type DoorCredentialPolicy, type RegisterIssuer, type VerifierClient } from '../src/credential';

const f = parse(readFileSync(new URL('../../../federation.yaml', import.meta.url), 'utf8')) as { registry: never; towns: never; credentials: { issuers: RegisterIssuer[] }; doors: Array<{ estate: string; credentialProofs?: DoorCredentialPolicy }> };
const issuers = f.credentials.issuers;
const policy = f.doors.find((d) => d.estate === 'impact-agent')!.credentialProofs!;

describe('verifierChains (audit P10-federation-10)', () => {
  it('a trusted issuer is verified against ITS OWN registry and validator, never an untrusted issuer\'s row', () => {
    const accepted = acceptedIssuers(policy, issuers);
    const table = verifierChains(f, accepted).chains;
    for (const i of accepted) {
      const c = table[String(i.chainId)];
      if (i.attestationRegistry) expect(c?.attestationRegistry?.toLowerCase()).toBe(i.attestationRegistry.toLowerCase());
      if (i.universalSignatureValidator) expect(c?.universalSignatureValidator?.toLowerCase()).toBe(i.universalSignatureValidator.toLowerCase());
    }
    const untrusted = issuers.find((i) => i.id === 'faithnet-gate-issuer')!; expect(policy.issuers).not.toContain(untrusted.id);
    expect(Object.values(table).some((c) => c.attestationRegistry?.toLowerCase() === untrusted.attestationRegistry!.toLowerCase())).toBe(false);
  });

  it('two declarations for one chain that disagree fail closed', () => {
    const a = { id: 'a', chainId: 7, attestationRegistry: '0x' + '11'.repeat(20), rpcEnv: 'RPC_7' } as unknown as RegisterIssuer;
    const b = { id: 'b', chainId: 7, attestationRegistry: '0x' + '22'.repeat(20), rpcEnv: 'RPC_7' } as unknown as RegisterIssuer;
    expect(() => verifierChains({ registry: { chainId: 1, address: '0x' }, towns: [] }, [a, b])).toThrow(/two different contract sets/);
  });

  it('a chain with no declared endpoint is left out, not read through neutral ground\'s endpoint', () => {
    const a = { id: 'a', chainId: 7, attestationRegistry: '0x' + '11'.repeat(20) } as unknown as RegisterIssuer;
    const t = verifierChains({ registry: { chainId: 1, address: '0x' }, towns: [] }, [a]).chains;
    expect(t['7']).toBeUndefined();
    const n = verifierChains({ registry: { chainId: 1, address: '0x' }, towns: [] }, [{ ...a, chainId: 1 } as RegisterIssuer]).chains;
    expect(n['1']?.rpcEnv).toBe('FEDERATION_RPC_URL');
  });

  it('two declarations of one chain\'s endpoint that disagree fail closed; an omitted one never replaces a declared one (audit P10-federation-10)', () => {
    const a = { id: 'a', chainId: 7, rpcEnv: 'RPC_7A' } as unknown as RegisterIssuer;
    const b = { id: 'b', chainId: 7, rpcEnv: 'RPC_7B' } as unknown as RegisterIssuer;
    expect(() => verifierChains({ registry: { chainId: 1, address: '0x' }, towns: [] }, [a, b])).toThrow(/two different endpoints/);
    const t = verifierChains({ registry: { chainId: 1, address: '0x' }, towns: [{ chainId: 1, rpcEnv: 'NEUTRAL_RPC' }] }, [{ id: 'c', chainId: 1 } as unknown as RegisterIssuer]).chains;
    expect(t['1']?.rpcEnv).toBe('NEUTRAL_RPC');
  });

  it('a neutral-ground row that omits its endpoint, read before the one row that declares it, is no conflict (audit P10-federation-10, round 2)', () => {
    const t = verifierChains({ registry: { chainId: 1, address: '0x' }, towns: [] }, [{ id: 'a', chainId: 1 } as unknown as RegisterIssuer, { id: 'b', chainId: 1, rpcEnv: 'NEUTRAL_RPC' } as unknown as RegisterIssuer]).chains;
    expect(t['1']?.rpcEnv).toBe('NEUTRAL_RPC');
  });

  it('the verifier is handed the chain table of the trusted issuers only, whatever register the caller holds (audit P10-federation-10)', async () => {
    let sent: { chains?: Record<string, { attestationRegistry?: string }> } = {};
    const spy = { verify: async (b: unknown) => { sent = b as typeof sent; return { valid: false, reason: 'proof_invalid' }; }, health: async () => ({}) } as unknown as VerifierClient;
    await credentialVerify({ client: spy, issuers, fed: f, policy, consume: async () => 'CONSUMED' as const, consumeChallenge: async () => 'CONSUMED' as const })({} as never, { audience: 'x', nonce: '0x00' } as never);
    const untrusted = issuers.find((i) => i.id === 'faithnet-gate-issuer')!;
    expect(Object.values(sent.chains ?? {}).some((c) => c.attestationRegistry?.toLowerCase() === untrusted.attestationRegistry!.toLowerCase())).toBe(false);
    expect(Object.keys(sent.chains ?? {}).length).toBeGreaterThan(0);
  });
});
