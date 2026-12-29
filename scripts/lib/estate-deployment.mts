// The contracts package supplies the epoch check. Operators supply the actual manifest.
// These legacy scripts cover only the two existing development estates.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { deploymentEpoch, type DeploymentAuthority } from '@agenticprimitives/contracts/deployment-epoch';
import type { Address } from 'viem';

// 34348: Faithnet's own manifest, contracts generation 5 (2026-12-28). 34349: Core 3aa467f6, deployments-hopechain.json.
// The epoch binds account authority. Pin the full ordered enforcer set as well.
const deployments = new Map([
  [34348, { generation: 5, epoch: 'ep_63aeacc145f88b42', contracts: '0807a5fc6e13ae781b6721f2f8398c44209a8ed1dbc3533be06077c3b06d99d1' }],
  [34349, { generation: 4, epoch: 'ep_baf9bc2b7f2252cd', contracts: '14494d4df92b6bcfe89c8ed9df1534b3ec5d38c2f48f4a76b61559523059fe98' }],
]);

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
  if (m.chainId !== chainId) throw new Error(`the manifest is chain ${String(m.chainId)}, not ${chainId}`);
  const out: Record<string, unknown> = { chainId, generation: m.contractsGeneration };
  for (const k of KEYS) {
    const v = m[k];
    if (typeof v !== 'string' || !/^0x(?!0{40}$)[0-9a-fA-F]{40}$/.test(v)) throw new Error(`the manifest for chain ${chainId} has no ${k}`);
    out[k] = v;
  }
  const pin = deployments.get(chainId);
  if (!pin || m.contractsGeneration !== pin.generation ||
      deploymentEpoch(m as unknown as DeploymentAuthority, { existingDevelopment: true }) !== pin.epoch ||
      createHash('sha256').update(KEYS.map(k => String(out[k]).toLowerCase()).join('|')).digest('hex') !== pin.contracts)
    throw new Error(`unexpected deployment for chain ${chainId}`);
  return out as unknown as EstateDeployment;
}

export function deploymentFor(chainId: number, path = process.env[`AP_FEDERATION_DEPLOYMENT_${chainId}`]): EstateDeployment {
  if (!deployments.has(chainId)) throw new Error(`no deployment manifest is known for chain ${chainId}`);
  if (!path) throw new Error(`set AP_FEDERATION_DEPLOYMENT_${chainId} to the reviewed operator manifest path`);
  return parseDeployment(JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>, chainId);
}
