// The contracts a script names are READ from the Ring 0 deployment manifest the pinned `@agenticprimitives/contracts`
// release ships (`deployments-<chain>.json`), selected by CHAIN ID — never typed into a script. A redeployment (generation 4
// replaced every address a generation-1 script carried) then changes ONE pin, not four scripts; a chain with no manifest is
// an error, never a guess. The manifest's `contractsGeneration` is returned so a caller can print which one it ran against.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import type { Address } from 'viem';

const require = createRequire(import.meta.url);
/** chain id → the manifest's name in `@agenticprimitives/contracts`. */
const MANIFEST: Record<number, string> = { 34348: 'faithchain', 34349: 'hopechain' };

export interface EstateDeployment {
  chainId: number;
  generation: number;
  delegationManager: Address;
  timestampEnforcer: Address;
  valueEnforcer: Address;
  allowedTargetsEnforcer: Address;
  allowedMethodsEnforcer: Address;
  digestBindingEnforcer: Address;
  paymentEnforcer: Address;
  universalSignatureValidator: Address;
}
const KEYS = ['delegationManager', 'timestampEnforcer', 'valueEnforcer', 'allowedTargetsEnforcer', 'allowedMethodsEnforcer', 'digestBindingEnforcer', 'paymentEnforcer', 'universalSignatureValidator'] as const;

/** Parse a manifest object for `chainId`; every address a script uses must be present and well-formed. */
export function parseDeployment(m: Record<string, unknown>, chainId: number): EstateDeployment {
  if (Number(m.chainId) !== chainId) throw new Error(`the manifest is chain ${String(m.chainId)}, not ${chainId}`);
  const out: Record<string, unknown> = { chainId, generation: Number(m.contractsGeneration ?? 0) };
  for (const k of KEYS) {
    const v = m[k];
    if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(v)) throw new Error(`the manifest for chain ${chainId} has no ${k}`);
    out[k] = v;
  }
  return out as unknown as EstateDeployment;
}

/** The deployment of `chainId` from the pinned contracts release. */
export function deploymentFor(chainId: number): EstateDeployment {
  const name = MANIFEST[chainId];
  if (!name) throw new Error(`no deployment manifest is known for chain ${chainId} (known: ${Object.keys(MANIFEST).join(', ')})`);
  return parseDeployment(JSON.parse(readFileSync(require.resolve(`@agenticprimitives/contracts/deployments-json/${name}`), 'utf8')) as Record<string, unknown>, chainId);
}
