// Mount in the authorized issuer vault host. The transaction and its access
// capability stay on that side. Worker RPC transports only method inputs/results.
import {allocateStatusListIndex,credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import {createIssuerVault,type IssuerProfile} from '@ap-federation/federated-email';
import type {Services} from './worker.js';

type Storage=Parameters<typeof createIssuerVault>[0];
type Vault=Services['ISSUER_VAULT'];
type History=Vault['createCredentialStatusHistory'];

export function emailVaultOperator(profile:IssuerProfile, store:Storage, initialize:History):Vault {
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
      if (proposed.type!=='EmailVerified' || proposed.issuer!==account || proposed.profileDigest!==credentialDigestOf(profile))
        throw Error('wrong_issuer_profile');
      return vault.reserve(key,proposed);
    },
  };
}
