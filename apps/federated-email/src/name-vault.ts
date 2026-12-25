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

/** `member` is the same issuer's second type (spec 465 §4). It shares the
 * account, the slots and the token list, and has its own profile and policy. */
export function nameVaultOperator(profile:IssuerProfile, store:Storage, initialize:History, member?:IssuerProfile):Vault {
  const {account,tokenList,pins}=structuredClone(profile);
  const second=member&&structuredClone(member);
  if(second&&(second.account!==account||second.tokenList!==tokenList||second.pins.policyDigest===pins.policyDigest||
      credentialDigestOf(second)===credentialDigestOf(profile)))throw Error('wrong_issuer_profile');
  const vault=createIssuerVault(store,account,tokenList,{credentialDigestOf,allocateStatusListIndex});
  return {
    ...vault,
    async createCredentialStatusHistory(origin) {
      if (origin.issuer!==account || (origin.policyDigest!==pins.policyDigest && origin.policyDigest!==second?.pins.policyDigest) || origin.slots.length!==2 ||
          origin.slots[0]?.list!=='jose' || origin.slots[1]?.list!==tokenList) throw Error('wrong_issuer_history');
      return initialize(origin);
    },
    async reserve(key,proposed) {
      // Each type is reserved under its own profile and its own handle prefix. No other type is reserved here.
      const expected=proposed.type==='NameRegistered'?{profile,prefix:'a'}:
        proposed.type==='EstateMember'&&second?{profile:second,prefix:'b'}:undefined;
      if (!expected || proposed.issuer!==account || proposed.profileDigest!==credentialDigestOf(expected.profile) ||
          proposed.receiptRef!==undefined || !proposed.offerRef.startsWith(expected.prefix)) throw Error('wrong_issuer_profile');
      return vault.reserve(key,proposed);
    },
  };
}
