// The estate vault's rules for an observer's witness, written again here from the rules and not from the file
// (ap-home apps/vault/src/issuer-publication-observer.ts). The observer's output must pass these unchanged:
//
//   - the witness is a closed eight-member record that names exactly the bound issuer, observer, sequence and receipt
//   - it was observed no later than now, is still fresh, and its window is at most 300 seconds
//   - the observer is on ANOTHER chain than the issuer and is not the issuer's address
//   - the verifier's chain is the observer's chain; its finalized block is at most 300 seconds old
//   - the observer's address holds CONTRACT code (not empty, not an EIP-7702 designator) at the finalized and the
//     latest block, and `isValidSignature(digest, signature)` answers the ERC-1271 magic value at both
//   - `digest` is the SHA-256 of the seven-member body in JCS form, passed as is (no EIP-191 wrapping by the caller)
//
// The digest is computed with an independent serializer (node:crypto, members sorted by name).
import { createHash } from 'node:crypto';
import type { Address, Hex } from 'viem';

function serialize(value: unknown): string {
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw Error('integers only');
    return String(value);
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw Error('unexpected member');
  const members = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return '{' + members.map(([k, v]) => JSON.stringify(k) + ':' + serialize(v)).join(',') + '}';
}
export const jcsSha256 = (record: unknown): string => createHash('sha256').update(serialize(record), 'utf8').digest('hex');

export interface Binding { issuer: string; observerId: string; sequence: number; receiptDigest: string }
export interface VerifierChain {
  getChainId(): Promise<number>;
  getBlock(input: { blockTag: 'finalized' | 'latest' }): Promise<{ number: bigint; hash: Hex; timestamp: bigint }>;
  getCode(input: { address: Address; blockNumber: bigint }): Promise<Hex | undefined>;
  isValidSignature(input: { address: Address; digest: Hex; signature: Hex; blockNumber: bigint }): Promise<Hex>;
}
const MAX_AGE_MS = 300_000;
const account = (id: string) => {
  const m = /^eip155:([1-9][0-9]*):(0x[0-9a-f]{40})$/.exec(id);
  if (!m || /^0x0{39}[01]$/.test(m[2]!)) throw Error('invalid_observer_installation');
  return { chainId: Number(m[1]), address: m[2] as Address };
};
const time = (n: unknown): n is number => Number.isSafeInteger(n) && Number(n) >= 0;

export async function verifyAsVault(
  install: { issuer: string; observerId: string; now(): number; chain: VerifierChain }, binding: Binding, value: unknown,
) {
  const owner = account(install.issuer), observer = account(install.observerId);
  if (owner.chainId === observer.chainId || owner.address === observer.address) throw Error('invalid_observer_installation');
  if (binding.issuer !== install.issuer || binding.observerId !== install.observerId) return null;
  const names = ['type', 'issuer', 'observerId', 'sequence', 'receiptDigest', 'observedAtMs', 'freshUntilMs', 'signature'];
  const record = value as Record<string, unknown>;
  if (!record || Object.getPrototypeOf(record) !== Object.prototype || Reflect.ownKeys(record).length !== 8 ||
      !names.every((k) => Object.getOwnPropertyDescriptor(record, k)?.value !== undefined)) return null;
  const { type, issuer, observerId, sequence, receiptDigest, observedAtMs, freshUntilMs, signature } = record;
  const at = install.now();
  if (type !== 'IssuerPublicationObservationV1' || issuer !== binding.issuer || observerId !== binding.observerId ||
      sequence !== binding.sequence || receiptDigest !== binding.receiptDigest || !time(observedAtMs) || !time(freshUntilMs) ||
      observedAtMs > at || freshUntilMs <= at || freshUntilMs - observedAtMs > MAX_AGE_MS ||
      typeof signature !== 'string' || signature.length > 8194 || !/^0x(?:[a-f0-9]{2})+$/i.test(signature)) return null;
  const body = { type, issuer, observerId, sequence, receiptDigest, observedAtMs, freshUntilMs };
  const digest = ('0x' + jcsSha256(body)) as Hex;
  const { chain } = install;
  if (await chain.getChainId() !== observer.chainId) return null;
  const [block, tip] = await Promise.all([chain.getBlock({ blockTag: 'finalized' }), chain.getBlock({ blockTag: 'latest' })]);
  const recorded = Number(block.timestamp) * 1000, latest = Number(tip.timestamp) * 1000;
  if (block.number < 1n || tip.number < block.number || recorded > latest || latest > at || at >= recorded + MAX_AGE_MS) return null;
  for (const blockNumber of new Set([block.number, tip.number])) {
    const code = await chain.getCode({ address: observer.address, blockNumber });
    if (typeof code !== 'string' || !/^0x(?:[0-9a-f]{2})+$/i.test(code) || /^0xef0100/i.test(code)) return null;
    const magic = await chain.isValidSignature({ address: observer.address, digest, signature: signature as Hex, blockNumber });
    if (typeof magic !== 'string' || magic.toLowerCase() !== '0x1626ba7e') return null;
  }
  return {
    ...binding, observerRef: 'sha256:' + jcsSha256({ ...body, signature }), observedAtMs,
    freshUntilMs: Math.min(recorded + MAX_AGE_MS, freshUntilMs),
  };
}
