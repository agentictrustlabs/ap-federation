// REVOKE A DELEGATION ON CHAIN AS A SMART AGENT (the delegate or the delegator), through its Home — for a wire whose delegate is a
// person's Smart Agent, which has no key to send with: the call is the agent's own `execute`, a UserOperation her custodian signs
// (persona-sign at the Home) and the Home submits (scripts/lib/send-as-account.mts). `revokeDelegationByOwner` admits the delegator
// OR the delegate as msg.sender; nothing else changes, and the SA address does not move.
//
//   set -a; . .secrets/ops.env; set +a; npx tsx scripts/revoke-delegation-as-account.mts --file <json> --by <persona handle> [--home https://www.faithnet.me] [--path wire]
import { readFileSync } from 'node:fs';
import { createPublicClient, encodeFunctionData, http, type Address, type Hex } from 'viem';
import { hashDelegation, type Delegation } from '@agenticprimitives/delegation';
import { deploymentFor } from './lib/estate-deployment.mts';
import { sendAsAccount } from './lib/send-as-account.mts';

const arg = (k: string): string | undefined => { const i = process.argv.indexOf(`--${k}`); return i >= 0 ? process.argv[i + 1] : undefined; };
const file = arg('file'); const by = arg('by'); const home = (arg('home') ?? 'https://www.faithnet.me').replace(/\/$/, ''); const path = arg('path') ?? 'wire';
if (!file || !by) { console.error('usage: revoke-delegation-as-account.mts --file <json> --by <handle> [--home <url>] [--path wire]'); process.exit(2); }
const RPC = (process.env.FEDERATION_RPC_URL ?? '').trim() || (() => { console.error('FEDERATION_RPC_URL is required'); process.exit(1); })();
const doc = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
const chainId = Number(doc.chainId ?? 34348);
const raw = doc[path] as { delegator: Address; delegate: Address; authority: Hex; caveats: Array<{ enforcer: Address; terms: Hex; args?: Hex }>; salt: string | number; signature: Hex } | undefined;
if (!raw?.delegator) { console.error(`${file} has no delegation at .${path}`); process.exit(1); }
const d: Delegation = { ...raw, salt: BigInt(raw.salt), caveats: raw.caveats.map((c) => ({ ...c, args: c.args ?? '0x' })) } as Delegation;
// The manager is the chain's CURRENT deployment; a wire that names another one is not this chain's to revoke here.
const DM = deploymentFor(chainId).delegationManager as Address;
if (typeof doc.delegationManager === 'string' && doc.delegationManager.toLowerCase() !== DM.toLowerCase()) { console.error(`${file} names DelegationManager ${doc.delegationManager}, the chain ${chainId} deployment names ${DM} — nothing sent`); process.exit(1); }
const CAVEAT = { type: 'tuple[]', name: 'caveats', components: [{ name: 'enforcer', type: 'address' }, { name: 'terms', type: 'bytes' }, { name: 'args', type: 'bytes' }] } as const;
const DELEGATION = { type: 'tuple', name: 'delegation', components: [{ name: 'delegator', type: 'address' }, { name: 'delegate', type: 'address' }, { name: 'authority', type: 'bytes32' }, CAVEAT, { name: 'salt', type: 'uint256' }, { name: 'signature', type: 'bytes' }] } as const;
const ABI = [
  { type: 'function', name: 'revokeDelegationByOwner', stateMutability: 'nonpayable', inputs: [DELEGATION], outputs: [] },
  { type: 'function', name: 'isRevoked', stateMutability: 'view', inputs: [{ name: 'h', type: 'bytes32' }], outputs: [{ type: 'bool' }] },
] as const;
const pc = createPublicClient({ transport: http(RPC) });
const digest = hashDelegation(d, chainId, DM);
const isRevoked = () => pc.readContract({ address: DM, abi: ABI, functionName: 'isRevoked', args: [digest] });
if (await isRevoked()) { console.log(`${digest} (${d.delegator} → ${d.delegate}) is already revoked on chain ${chainId}`); process.exit(0); }

const j = async (r: Response) => { const t = await r.text(); try { return JSON.parse(t) as Record<string, unknown>; } catch { return { _raw: t.slice(0, 200) }; } };
const si = await j(await fetch(`${home}/connect/demo-signin`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ handle: by, client_id: 'demo-web' }) }));
const session = String(si.homeSession ?? ''); const agent = String(si.agent ?? '').toLowerCase();
if (!session) throw new Error(`no session for ${by} at ${home}`);
const sender = [d.delegate, d.delegator].find((a) => a.toLowerCase() === agent);
if (!sender) { console.error(`${by}'s agent is ${agent}, neither the delegate ${d.delegate} nor the delegator ${d.delegator} — nothing sent`); process.exit(1); }
const sign = async (h: Hex): Promise<Hex> => { const b = await j(await fetch(`${home}/connect/persona-sign`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${session}` }, body: JSON.stringify({ digest: h }) })); if (!b.signature) throw new Error(`persona-sign: ${JSON.stringify(b).slice(0, 140)}`); return b.signature as Hex; };
const tx = await sendAsAccount({ home, sender: sender as Address, session, call: { to: DM, data: encodeFunctionData({ abi: ABI, functionName: 'revokeDelegationByOwner', args: [d as never] }) }, sign });
let revoked = false;
for (let i = 0; i < 10 && !revoked; i++) { revoked = await isRevoked(); if (!revoked) await new Promise((r) => setTimeout(r, 1500)); }
console.log(`${revoked ? 'revoked' : 'NOT revoked'}: ${d.delegator} → ${d.delegate} · ${digest} on chain ${chainId} (tx ${tx}, sent as the ${sender.toLowerCase() === d.delegate.toLowerCase() ? 'delegate' : 'delegator'} ${sender} through ${home})`);
if (!revoked) process.exit(1);
