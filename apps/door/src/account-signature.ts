// THE ACCOUNT'S VOICE, CLASSIFIED FIRST (Ring 0 spec 448 §0, review M-3) — the one signature question the door asks.
//
//   no code or a contract → the chain's `UniversalSignatureValidator.isValidSig(account, hash, signature)`, as before: ECDSA for
//                           an EOA, ERC-1271 for a deployed Smart Agent, ERC-6492 for a counterfactual one;
//   an EIP-7702 designator → ECDSA by the address's own key, recovered HERE. Its attached code is never asked: it answers
//                           whatever the holder of one authorization chose, and the validator would route the question to it.
//
// This is Ring 0's own reader's rule (`chain-state-viem` `readSignatureValid`), applied to the door's two reads: the request
// proof's signer and a presentation's subject. A code read that fails is no voice (fail closed), never a fallback.
import { recoverAddress, type Address, type Hex } from 'viem';
import { classifyAccountCode } from '@agenticprimitives/types';

export const VALIDATOR_ABI = [
  { type: 'function', name: 'isValidSig', stateMutability: 'view', inputs: [{ name: 'signer', type: 'address' }, { name: 'hash', type: 'bytes32' }, { name: 'sig', type: 'bytes' }], outputs: [{ type: 'bool' }] },
] as const;

/** What the door needs of a chain to classify an account and ask its validator about a signature. */
export interface AccountSignatureClient {
  getCode(args: { address: Address }): Promise<Hex | undefined>;
  readContract(args: { address: Address; abi: typeof VALIDATOR_ABI; functionName: 'isValidSig'; args: readonly [Address, Hex, Hex] }): Promise<unknown>;
}

export async function verifyAccountSignature(
  side: { pub: AccountSignatureClient; validator: Address },
  { account, hash, signature }: { account: Address; hash: Hex; signature: Hex },
): Promise<boolean> {
  let code: Hex | undefined;
  try { code = await side.pub.getCode({ address: account }); } catch { return false; }
  if (classifyAccountCode(code) === 'eip7702-designator') {
    try { return (await recoverAddress({ hash, signature })).toLowerCase() === account.toLowerCase(); } catch { return false; }
  }
  try {
    return (await side.pub.readContract({ address: side.validator, abi: VALIDATOR_ABI, functionName: 'isValidSig', args: [account, hash, signature] })) === true;
  } catch { return false; }
}
