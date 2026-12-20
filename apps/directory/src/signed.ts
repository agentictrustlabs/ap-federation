// WHAT A TOWN'S OWN KEY SAYS — EIP-191 personal_sign over canonical JSON (every object's keys sorted), the bytes
// AP Studio's `town publish` and `town join` sign. Checked here with no session and no account.
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';

export function canonical(v: unknown): string {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return '{' + Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonical(o[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s: string) => Uint8Array.from(s.match(/../g)!.map((x) => parseInt(x, 16)));

/** The address that signed `message` (EIP-191), or null. */
export function recoverSigner(message: string, signature: unknown): string | null {
  if (!/^0x[0-9a-fA-F]{130}$/.test(String(signature))) return null;
  try {
    const msg = new TextEncoder().encode(message);
    const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${msg.length}`);
    const all = new Uint8Array(prefix.length + msg.length);
    all.set(prefix); all.set(msg, prefix.length);
    const sig = unhex(String(signature).slice(2));
    const v = sig[64]!;
    const bit = v >= 27 ? v - 27 : v;
    if (bit !== 0 && bit !== 1) return null;
    const pub = secp256k1.Signature.fromCompact(sig.slice(0, 64)).addRecoveryBit(bit).recoverPublicKey(keccak_256(all)).toRawBytes(false);
    return '0x' + hex(keccak_256(pub.slice(1)).slice(-20));
  } catch { return null; }
}

export const signedBy = (value: unknown, signature: unknown, signer: unknown): boolean => {
  const got = recoverSigner(canonical(value), signature);
  return !!got && got.toLowerCase() === String(signer).toLowerCase();
};

/** Good for ten minutes either way of now: long enough to send, too short to keep. */
export const fresh = (at: unknown, now = Date.now()): boolean => Number.isFinite(Date.parse(String(at))) && Math.abs(Date.parse(String(at)) - now) < 10 * 60_000;
