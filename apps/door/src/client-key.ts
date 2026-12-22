// WHO STANDS BEHIND A CLIENT KEY, READ ON THE ACCOUNT'S OWN CHAIN — the binding half of the door's strict RFC 9421 check
// (`./http-signature.ts`; Ring 0 spec 442 §3 `ClientKeyBindingV1`).
//
// The account is classified first (Ring 0 spec 448 §0, the door's `verifyAccountSignature`), and the class decides the rule —
// one rule per class, never one tried after another (ADR-0013):
//
//   a CONTRACT (a Smart Agent) — its custody epoch is read now (`custodyEpoch()`; an account that does not answer has none and
//       is refused), the binding must be under it (a rotation or recovery bumps the epoch and kills every binding under the
//       old one), AND the binding's key must be a live row of the account's own `atl:clientKeys` record on that chain (the
//       explicit revocation: the account removes the row). A chain whose profile resolver this door does not know is refused.
//   NO CODE or an EIP-7702 DESIGNATOR (an EOA-class account, e.g. a visitor's pairwise account) — there is no custody epoch to
//       read and no record the door can expect it to have written, so the binding is under epoch 0 and may live at most
//       EOA_MAX_BINDING_SECONDS: revocation is expiry (or retiring the account). The account's own key signed the binding, the
//       same key that signs every request proof — the binding adds the client key, never more authority.
//
// Then Ring 0's `verifySignedClientKeyBinding`: shape → alg the field verifies (ES256/EdDSA) → names this account on this
// chain → a door-client scope (service | person) → epoch → window → the signature in the account's own voice, classified by
// Ring 0's `createClassifiedHashVerifier` (ERC-1271 for a contract; ECDSA for no code or a designator — an undeployed,
// counterfactual Smart Agent is not answered, so it cannot bind a client key until it is deployed).
import { verifySignedClientKeyBinding, decodeClientKeys, liveClientKeys, CLIENT_KEYS, agentProfileResolverAbi } from '@agenticprimitives/agent-profile';
import { classifyAccountCode } from '@agenticprimitives/types';
import type { Address, Hex } from 'viem';
import { createClassifiedHashVerifier } from '@agenticprimitives/chain-state-viem';
import type { AccountSignatureClient } from './account-signature';
import type { BindingVerifier } from './http-signature';

/** The longest an EOA-class account's binding may be valid (notAfter − notBefore): one day. */
export const EOA_MAX_BINDING_SECONDS = 86_400;

const CUSTODY_EPOCH_ABI = [{ type: 'function', name: 'custodyEpoch', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint64' }] }] as const;

/** What the door needs of one chain to judge a binding there. */
export interface ChainSide {
  pub: AccountSignatureClient & { readContract(args: { address: Address; abi: unknown; functionName: string; args?: readonly unknown[] }): Promise<unknown> };
  /** The profile resolver that holds `atl:clientKeys` on this chain, or null when this door does not know it. */
  profileResolver: Address | null;
}

export function bindingVerifier(sideFor: (chainId: number) => ChainSide | null): BindingVerifier {
  return async (signed, now, purpose) => {
    const chainId = Number(signed?.chainId);
    const account = String(signed?.verifyingContract ?? '').toLowerCase() as Address;
    if (!Number.isSafeInteger(chainId) || !/^0x[0-9a-f]{40}$/.test(account)) return { ok: false, code: 'bad_shape' };
    const side = sideFor(chainId);
    if (!side) return { ok: false, code: 'chain_unreachable', detail: `eip155:${chainId}` };
    let code: Hex | undefined;
    try { code = await side.pub.getCode({ address: account }); } catch { return { ok: false, code: 'account_unreadable' }; }
    const cls = classifyAccountCode(code);
    // The workload binding is maintained by a Smart Agent with a live registry record and custody epoch (§5.2).
    if (signed.binding?.scope === 'workload' && cls !== 'contract') return { ok: false, code: 'workload_account_required' };
    let epoch: number;
    if (cls === 'contract') {
      try { epoch = Number(await side.pub.readContract({ address: account, abi: CUSTODY_EPOCH_ABI, functionName: 'custodyEpoch' })); }
      catch { return { ok: false, code: 'no_custody_epoch', detail: 'the account answers no custodyEpoch()' }; }
      if (!side.profileResolver) return { ok: false, code: 'record_unreadable', detail: `no profile resolver known for eip155:${chainId}` };
      let raw = '';
      try { raw = String(await side.pub.readContract({ address: side.profileResolver, abi: agentProfileResolverAbi, functionName: 'getStringProperty', args: [account, CLIENT_KEYS] })); }
      catch { return { ok: false, code: 'record_unreadable' }; }
      const record = decodeClientKeys(raw);
      const live = record ? liveClientKeys(record, { currentCustodyEpoch: epoch, now }) : [];
      // The registry permits one row per thumbprint. An attached proof supplements the already
      // verified door-client row with an account-signed workload authorization under this epoch.
      const listed = live.some(k => k.thumbprint === signed.binding.jwkThumbprint && k.alg === signed.binding.alg &&
        (!purpose || (k.clientId === signed.binding.clientId && k.notAfter >= signed.binding.notAfter)) &&
        (purpose === 'attached-workload' ? (k.scope === 'person' || k.scope === 'service') : k.scope === signed.binding.scope));
      if (!listed) return { ok: false, code: 'not_in_record', detail: 'the key is not a live row of the account\'s atl:clientKeys' };
    } else {
      // EOA class (no code, or an EIP-7702 designator): no epoch, a short life.
      epoch = 0;
      const life = Number(signed.binding?.notAfter) - Number(signed.binding?.notBefore);
      if (!(life > 0 && life <= EOA_MAX_BINDING_SECONDS)) return { ok: false, code: 'lifetime_too_long', detail: `${life}s > ${EOA_MAX_BINDING_SECONDS}s for an account with no custody epoch` };
    }
    const v = await verifySignedClientKeyBinding(signed, {
      // The account's own voice, classified by Ring 0 (spec 448 §0): a contract answers by ERC-1271; no code or an EIP-7702
      // designator by ECDSA over the digest, recovered here — its attached code is never asked.
      erc1271Verifier: createClassifiedHashVerifier(side.pub as never),
      currentCustodyEpoch: epoch, now, ...(purpose ? { expectScope: 'workload' as const } : {}),
    });
    return v.ok ? { ok: true } : { ok: false, code: v.reason, ...(v.detail ? { detail: v.detail } : {}) };
  };
}
