// THE CHAIN-SIDE CHECKS THE OPERATOR SCRIPTS AND GATES MAKE — one place, so no script hand-writes a boolean check.
//
// Spec 450 wave 1: a delegation check (`isRevoked`, `verifySignature`) answers `{ answer, observation }` — the answer AND the
// chain read it rested on — and a plain boolean now reads as revoked / not verified. `mandateChecks` builds them with
// `delegationChecksFromObservations` over the observation cache's ACT reads (always a fresh chain read, age 0). And a
// signature by an ACCOUNT is judged by what the address IS, classified first (spec 448 §0, review M-3): no code or an EIP-7702
// designator by ECDSA only, a contract by ERC-1271 on itself — never by asking a designator's attached code.
import { createPublicClient, hashMessage, http, type Address, type Hex, type PublicClient } from 'viem';
import { createAuthorityObservationCache, createChainAuthorityReader, delegationChecksFromObservations } from '@agenticprimitives/chain-state';
import { createClassifiedHashVerifier, createViemChainProvider, type ViemPublicClientLike } from '@agenticprimitives/chain-state-viem';
import { hashDelegation, type Delegation } from '@agenticprimitives/delegation';

/** `(signer, hash, signature) → does the account accept it`, classified first; a failed read is `false` (no voice). */
export const classifiedIsValidSig = (pub: Pick<PublicClient, 'getCode' | 'readContract'>) => {
  const v = createClassifiedHashVerifier(pub as never);
  return (signer: Address, hash: Hex, signature: Hex): Promise<boolean> => v.verifyHash({ address: signer, hash, signature });
};

export interface MandateChainConfig { chainId: number; rpcUrl: string; delegationManager: Address; universalSignatureValidator: Address; client?: ViemPublicClientLike }

/**
 * The checks a release judges a mandate with: revocation on the DelegationManager and the signature, each returned with
 * its observation, plus the digest itself.
 *
 * THE FORM A WIRE IS SIGNED IN. Every wire these ceremonies mint is signed as EIP-191 over the EIP-712 digest (a persona's
 * custodian signs it that way), so the validator is asked about `hashMessage({ raw: digest })` — as `mandateChecks` always
 * did. The wrapping is done at the READ, below the observation cache, so the observation still names the delegation's own
 * digest (a decision refuses a read that judged another one) and no observation is rewritten.
 */
export function observedMandateChecks(chain: MandateChainConfig) {
  const inner: ViemPublicClientLike = chain.client ?? (createPublicClient({ transport: http(chain.rpcUrl) }) as unknown as ViemPublicClientLike);
  const client: ViemPublicClientLike = {
    getBlock: (a) => inner.getBlock(a),
    getCode: (a) => inner.getCode(a),
    readContract: (a) => {
      const call = a as { functionName?: string; args?: readonly unknown[] };
      return call.functionName === 'isValidSig' && call.args
        ? inner.readContract({ ...call, args: [call.args[0], hashMessage({ raw: call.args[1] as Hex }), call.args[2]] })
        : inner.readContract(a);
    },
  };
  const provider = createViemChainProvider({
    source: 'ap-federation-gate', delegationManager: chain.delegationManager, universalSignatureValidator: chain.universalSignatureValidator, client,
  });
  const reader = createChainAuthorityReader({ chainId: chain.chainId, providers: [provider] });
  const cache = createAuthorityObservationCache({ reader, deployment: `${chain.chainId}:${chain.delegationManager}:${chain.universalSignatureValidator}`.toLowerCase() });
  return delegationChecksFromObservations(cache.act, (d: Delegation) => hashDelegation(d, chain.chainId, chain.delegationManager));
}
