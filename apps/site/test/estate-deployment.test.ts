// Existing development records must match both the operator pins and the federation register.
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const root = new URL('../../../', import.meta.url);
// The scripts are not part of this workspace's compilation (rootDir), so the helper is loaded by URL, not imported.
const { deploymentFor, parseDeployment } = (await import(new URL('scripts/lib/estate-deployment.mts', root).href)) as {
  deploymentFor: (chainId: number, file?: string) => { generation: number; delegationManager: string };
  parseDeployment: (m: Record<string, unknown>, chainId: number) => unknown;
};
const fed = parse(readFileSync(new URL('federation.yaml', root), 'utf8')) as { estates: Array<{ id: string; chainId: number; homeChainId?: number; delegationManager?: string }> };

describe('the deployment the scripts read', () => {
  it('is the generation each chain runs, and agrees with the DelegationManager federation.yaml names', () => {
    for (const e of fed.estates) {
      if (!e.delegationManager) continue;
      const chainId = e.homeChainId ?? e.chainId;
      const home = deploymentFor(chainId, fileURLToPath(new URL(`./fixtures/estate-${chainId}.json`, import.meta.url)));
      expect(home.generation).toBe(chainId === 34348 ? 5 : 4);
      expect(home.delegationManager.toLowerCase(), `${e.id} on its home chain`).toBe(e.delegationManager.toLowerCase());
    }
  });
  it('requires an explicit manifest and pins both account authority and enforcers', () => {
    expect(() => deploymentFor(34348, '')).toThrow(/AP_FEDERATION_DEPLOYMENT_34348/);
    const current = JSON.parse(readFileSync(new URL('./fixtures/estate-34348.json', import.meta.url),'utf8'));
    for (const change of [
      {contractsGeneration: 4}, {agentAccountFactory: current.paymentEnforcer},
      {paymentEnforcer: current.timestampEnforcer}, {allowedMethodsEnforcer: '0x' + '0'.repeat(40)},
    ]) expect(() => parseDeployment({...current,...change}, 34348)).toThrow();
  });
  it('refuses a chain with no manifest and a manifest with a missing address', () => {
    expect(() => deploymentFor(1)).toThrow(/no deployment manifest/);
    expect(() => parseDeployment({ chainId: 34348, contractsGeneration: 4 }, 34348)).toThrow(/no delegationManager/);
    expect(() => parseDeployment({ chainId: 34349 }, 34348)).toThrow(/not 34348/);
  });
  it('twin: no ops script carries a generation-1 contract address (it would hash wires under a manager nothing knows)', () => {
    const gen1 = ['0x710cb1bF08C234Df397e0910331e0A29710EF4F7', '0x73A7B878168b7DE48677617179A8bE894f0Dfe96', '0x2156311097A936de1916a878bF53Bfd43c7b5715', '0xdBb2E47793393C499efB0f3fcbf6Ca8669791a41', '0xeDd56f500325D4701B9985A34e5Fa6EED6716137', '0x8759c1a6cEBF1D5069e9434EF46327Bf2ef69975'].map((a) => a.toLowerCase());
    const dir = new URL('scripts/', root);
    for (const f of readdirSync(dir).filter((n) => n.endsWith('.mts'))) {
      const text = readFileSync(new URL(f, dir), 'utf8').toLowerCase();
      for (const a of gen1) expect(text.includes(a), `${f} carries ${a}`).toBe(false);
    }
  });
});
