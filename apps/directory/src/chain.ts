// THE ROOT CHAIN'S WORD ON A NAME — read with two plain eth_calls through the root's public gateway, no token.
// `<label>.town` and `<label>.estate` registered at the root (AP Commons) are taken whoever registered them: the chain,
// not this directory, is the record of who owns a name.
import { keccak_256 } from '@noble/hashes/sha3';

export interface RootEnv { NAMING_RPC?: string; NAMING_REGISTRY?: string; TOWN_ROOT_NODE?: string; ESTATE_ROOT_NODE?: string }
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const sel = (sig: string) => hex(keccak_256(new TextEncoder().encode(sig)).slice(0, 4));
const word = (h: string) => h.replace(/^0x/, '').padStart(64, '0');

async function ethCall(rpc: string, to: string, data: string, f: typeof fetch): Promise<string> {
  const r = await f(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to, data }, 'latest'] }), signal: AbortSignal.timeout(8000) });
  const j = await r.json() as { result?: string; error?: unknown };
  if (!j.result) throw new Error('eth_call failed');
  return j.result;
}

/** Who owns `<label>.<root>` at the root, or null (unregistered, or the root is not configured / does not answer). */
export async function rootOwner(env: RootEnv, label: string, root: 'town' | 'estate', f: typeof fetch = fetch): Promise<string | null> {
  const node = root === 'town' ? env.TOWN_ROOT_NODE : env.ESTATE_ROOT_NODE;
  if (!env.NAMING_RPC || !env.NAMING_REGISTRY || !node) return null;
  try {
    const lh = hex(keccak_256(new TextEncoder().encode(label)));
    const child = await ethCall(env.NAMING_RPC, env.NAMING_REGISTRY, '0x' + sel('childNode(bytes32,bytes32)') + word(node) + lh, f);
    const owner = await ethCall(env.NAMING_RPC, env.NAMING_REGISTRY, '0x' + sel('owner(bytes32)') + word(child), f);
    const a = '0x' + owner.replace(/^0x/, '').slice(-40);
    return /^0x0{40}$/.test(a) ? null : a;
  } catch { return null; }
}
