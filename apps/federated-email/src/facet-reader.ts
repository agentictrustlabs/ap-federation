import {importJWK} from 'jose';
// Private relying-side reader. The caller selects neither an account,
// contract, JWK, grant nor block. Both suites share a single QBFT snapshot.
import {keccak256,toBytes,zeroHash,zeroAddress,type Address,type Hex} from 'viem';
import {parseIssuerDidWeb} from '@agenticprimitives/verifiable-credentials';
import {profile,type CommonsFinality} from './commons-qbft.js';
import {commonsClient} from './commons-reader.js';
import {finalizedSnapshot,issuerSettings,type Client,type Core,type Pins} from './issuer-trust.js';

type Suite='es256-vc-jose'|'es256-sd-jwt';
interface Facet {
  type:'IssuerKeyFacetV1';subjectAgent:Address;suite:Suite;keyId:string;
  credentialTypes:string[];validFrom:string;validUntil?:string;
  publicKeyJwk:{kty:'EC';crv:'P-256';x:string;y:string};
}
type Document={facet:Facet;facetHash:string;signature:Hex};
export interface Enrolled {
  did:string;
  facets:{suite:Suite;document:Document;attestation:Hex;akcsKeyId:string}[];
}
type Expected={credentialType:Hex;schemaId:Hex;issuer:Address;subject:Address;credentialHash:Hex};
type Anchor={registry:Address;uid:Hex};
type Signed={signer:Address;facetHash:string;signature:Hex};
export interface FacetCore extends Pick<Core,'readAgentType'> {
  computeAttestationUid(fields:Expected & {refUID:Hex;party2:Address;salt:bigint}):Hex;
  verifyIssuerKeyBinding(doc:Document,checks:{
    verifySaSignature(input:Signed):Promise<boolean>;
    checkAttestation(input:{subjectAgent:Address;facetHash:string}):Promise<boolean>;
  }):Promise<{ok:true;facet:Facet}|{ok:false}>;
  issuerKeyFacetValidAt(facet:Facet,seconds:number):boolean;
  verifyAnchoredCredential(client:unknown,query:Anchor & {expected:Expected}):Promise<{
    ok:true;attestation:{uid:Hex;refUID:Hex;party2:Address;bilateralConsentRef:Hex;offchainCredentialStatusList:Hex};
  }|{ok:false}>;
  isAttestationValid(client:unknown,query:Anchor):Promise<boolean>;
}
const credentialType=keccak256(toBytes('issuer-key-facet'));
const schemaId=keccak256(toBytes('ap.issuer-key-facet.v1'));
const keys={
  'es256-vc-jose':'issuer-key:vc-jose:email-verified-v1',
  'es256-sd-jwt':'issuer-key:sd-jwt:email-verified-v1',
};
function ensure(ok:unknown):asserts ok {if(!ok)throw Error('issuer_facets_unavailable');}
const fields=(x:object,expected:string)=>Object.keys(x).sort().join(' ')===expected;

export function createFacetReader(input:Pins,enrollment:Enrolled,core:FacetCore,options:{
  commons:CommonsFinality;readToken?:string;client?:Client;now?:()=>number;
}) {
  const p=structuredClone(input),{did,facets}=structuredClone(enrollment);
  const {issuer,resources}=issuerSettings(p);
  const parsed=parseIssuerDidWeb(did);
  ensure(p.finality===profile.finality&&parsed?.address===issuer&&'https://'+parsed.host===p.resourceOrigin&&
    typeof options.commons?.verifiedHead==='function'&&Array.isArray(facets)&&facets.length===2);
  const seen=new Set<string>(),points=new Set<string>(),ids=new Set<string>();
  for(const entry of facets) {
    const {suite,attestation,akcsKeyId}=entry;
    const {facet,facetHash,signature}=entry.document;
    const jwk=facet.publicKeyJwk;
    ensure((suite==='es256-vc-jose'||suite==='es256-sd-jwt')&&facet.suite===suite&&
      facet.type==='IssuerKeyFacetV1'&&facet.subjectAgent===issuer&&facet.keyId===keys[suite]&&
      fields(facet,'credentialTypes keyId publicKeyJwk subjectAgent suite type validFrom'+(facet.validUntil===undefined?'':' validUntil'))&&
      Array.isArray(facet.credentialTypes)&&facet.credentialTypes.length===1&&facet.credentialTypes[0]===resources.definition.id&&
      typeof facet.validFrom==='string'&&(facet.validUntil===undefined||typeof facet.validUntil==='string')&&
      fields(jwk,'crv kty x y')&&jwk.kty==='EC'&&jwk.crv==='P-256'&&
      [jwk.x,jwk.y].every(x=>typeof x==='string'&&/^[\w-]{43}$/.test(x))&&
      typeof akcsKeyId==='string'&&akcsKeyId.length>0&&/^0x(?!0{64}$)[0-9a-f]{64}$/.test(attestation)&&
      /^sha256:[0-9a-f]{64}$/.test(facetHash)&&/^0x[0-9a-fA-F]{130}$/.test(signature));
    seen.add(suite);points.add(jwk.x+'.'+jwk.y);ids.add(akcsKeyId);
  }
  ensure(seen.size===2&&points.size===2&&ids.size===2);
  const client=options.client??commonsClient(options.readToken);
  const clock=options.now??(()=>Math.floor(Date.now()/1000));
  async function liveness() {
    const at=clock();
    const snap=await finalizedSnapshot(client,p,{now:at},clock,options.commons);
    const chain=snap.reader.client;
    ensure(await snap.accountMatches(issuer,p.issuerCustodian)&&
      (await core.readAgentType(chain,p.agentProfileResolver,issuer)).type==='service');
    const checked=await Promise.all(facets.map(async({document,attestation})=>{
      await importJWK(document.facet.publicKeyJwk,'ES256');
      const credentialHash=('0x'+document.facetHash.slice(7)) as Hex;
      const expected={issuer,subject:issuer,credentialType,schemaId,credentialHash};
      const uid=core.computeAttestationUid({...expected,party2:zeroAddress,refUID:zeroHash,salt:BigInt(credentialHash)});
      ensure(uid===attestation);
      const target={registry:p.attestationRegistry,uid};
      const binding=await core.verifyIssuerKeyBinding(document,{
        async verifySaSignature({signer,facetHash,signature}){
          return signer===issuer && facetHash===document.facetHash &&
            snap.reader.verifier.verifyHash({address:issuer,hash:credentialHash,signature});
        },
        async checkAttestation({subjectAgent,facetHash}){
          ensure(subjectAgent===issuer&&facetHash===document.facetHash);
          const result=await core.verifyAnchoredCredential(chain,{...target,expected});
          if(!result.ok)return false;
          const row=result.attestation;
          return row.uid===uid&&row.refUID===zeroHash&&row.party2===zeroAddress&&row.bilateralConsentRef===zeroHash&&
            row.offchainCredentialStatusList===zeroHash&&await core.isAttestationValid(chain,target)===true;
        },
      });
      ensure(binding.ok&&core.issuerKeyFacetValidAt(binding.facet,at));
      return {keyId:binding.facet.keyId,live:true as const,facet:binding.facet};
    }));
    ensure(await snap.recheck());
    const exit=clock();
    ensure(exit>=at&&exit<snap.freshUntil&&checked.every(row=>core.issuerKeyFacetValidAt(row.facet,exit)));
    return structuredClone(checked);
  }
  return {
    liveness,
    async resolveFacet(keyId:string,context:{issuerDid:string;issuerAddress:Address;kid:string}){
      try {
        ensure(fields(context,'issuerAddress issuerDid kid')&&context.issuerDid===did&&
          context.issuerAddress===issuer&&context.kid===did+'#'+keyId&&keyId===keys['es256-vc-jose']);
        const vc=(await liveness()).find(entry=>entry.keyId===keyId);
        ensure(vc);
        return {ok:true as const,facet:vc.facet};
      }catch{return {ok:false as const,reason:'issuer_key_unresolved' as const};}
    },
  };
}
