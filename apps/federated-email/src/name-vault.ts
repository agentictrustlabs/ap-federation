// Spec 464 §4. The naming station's issuer vault operator. Mount it in the
// authorized naming vault host; the transaction and its access capability stay
// on that side. Separate from vault.ts because the released email vault
// bundle is locked to that file's bytes.
import {allocateStatusListIndex,credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import {createIssuerVault,type IssuerProfile} from '@ap-federation/federated-email';
import type {NameServices} from './name-worker.js';

type Storage=Parameters<typeof createIssuerVault>[0];
type Vault=NameServices['ISSUER_VAULT'];
type History=Vault['createCredentialStatusHistory'];

export function nameVaultOperator(profile:IssuerProfile, store:Storage, initialize:History):Vault {
  const {account,tokenList,pins}=structuredClone(profile);
  const vault=createIssuerVault(store,account,tokenList,{credentialDigestOf,allocateStatusListIndex});
  return {
    ...vault,
    async createCredentialStatusHistory(origin) {
      if (origin.issuer!==account || origin.policyDigest!==pins.policyDigest || origin.slots.length!==2 ||
          origin.slots[0]?.list!=='jose' || origin.slots[1]?.list!==tokenList) throw Error('wrong_issuer_history');
      return initialize(origin);
    },
    async reserve(key,proposed) {
      if (proposed.type!=='NameRegistered' || proposed.issuer!==account || proposed.profileDigest!==credentialDigestOf(profile) ||
          proposed.receiptRef!==undefined || !proposed.offerRef.startsWith('a')) throw Error('wrong_issuer_profile');
      return vault.reserve(key,proposed);
    },
  };
}
