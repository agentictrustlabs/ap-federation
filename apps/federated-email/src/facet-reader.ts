import {importJWK} from 'jose';
// Private relying-side reader. The caller selects neither an account,
// contract, JWK, grant nor block. Both suites share a single QBFT snapshot.
import {keccak256,numberToHex,toBytes,zeroHash,zeroAddress,type Address,type Hex} from 'viem';
import {parseIssuerDidWeb} from '@agenticprimitives/verifiable-credentials';
import {checkBlock,checkGenesis,profile,requireFresh,samePoint,type Checkpoint,type CommonsFinality,type HeaderReader} from './commons-qbft.js';
import {commonsClient,commonsHeaders} from './commons-reader.js';
import {finalizedSnapshot,issuerSettings,type Client,type Core,type Pins} from './issuer-trust.js';
import {stationResources} from './email-resources.js';
import {facetTypeSets,sameTypes} from './member-station.js';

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
function ensure(ok:unknown):asserts ok {if(!ok)throw Error('issuer_facets_unavailable');}
const fields=(x:object,expected:string)=>Object.keys(x).sort().join(' ')===expected;

/** Seconds before a view's own end of freshness at which it stops being reused. */
export const viewMargin=5;
type View={checked:{keyId:string;live:true;facet:any}[];point:Checkpoint;freshUntil:number};
export interface RecentView {view?:View;reading?:Promise<View>}
export function createFacetReader(input:Pins,enrollment:Enrolled,core:FacetCore,options:{
  commons:CommonsFinality;headers?:HeaderReader;readToken?:string;client?:Client;now?:()=>number;
  /** Holds the last verified view for repeated key resolution. Absent, every resolution reads in full. */
  recent?:RecentView;
}) {
  const p=structuredClone(input),{did,facets}=structuredClone(enrollment);
  const {issuer,resources,station}=issuerSettings(p);
  const keys=station.facetKeys;
  const parsed=parseIssuerDidWeb(did);
  ensure(p.finality===profile.finality&&parsed?.address===issuer&&'https://'+parsed.host===p.resourceOrigin&&
    typeof options.commons?.verifiedHead==='function'&&Array.isArray(facets)&&facets.length===2);
  // A key facet lists this station's type, or for the naming issuer its two
  // types (spec 465 §4). Both facets list the same types.
  const types=facetTypeSets(station,s=>s===station?resources.definition.id:stationResources(s,p.resourceOrigin).definition.id);
  const seen=new Set<string>(),points=new Set<string>(),ids=new Set<string>(),listed=new Set<number>();
  for(const entry of facets) {
    const {suite,attestation,akcsKeyId}=entry;
    const {facet,facetHash,signature}=entry.document;
    const jwk=facet.publicKeyJwk;
    ensure((suite==='es256-vc-jose'||suite==='es256-sd-jwt')&&facet.suite===suite&&
      facet.type==='IssuerKeyFacetV1'&&facet.subjectAgent===issuer&&facet.keyId===keys[suite]&&
      fields(facet,'credentialTypes keyId publicKeyJwk subjectAgent suite type validFrom'+(facet.validUntil===undefined?'':' validUntil'))&&
      sameTypes(facet.credentialTypes,types)&&
      typeof facet.validFrom==='string'&&(facet.validUntil===undefined||typeof facet.validUntil==='string')&&
      fields(jwk,'crv kty x y')&&jwk.kty==='EC'&&jwk.crv==='P-256'&&
      [jwk.x,jwk.y].every(x=>typeof x==='string'&&/^[\w-]{43}$/.test(x))&&
      typeof akcsKeyId==='string'&&akcsKeyId.length>0&&/^0x(?!0{64}$)[0-9a-f]{64}$/.test(attestation)&&
      /^sha256:[0-9a-f]{64}$/.test(facetHash)&&/^0x[0-9a-fA-F]{130}$/.test(signature));
    seen.add(suite);points.add(jwk.x+'.'+jwk.y);ids.add(akcsKeyId);listed.add(facet.credentialTypes.length);
  }
  ensure(seen.size===2&&points.size===2&&ids.size===2&&listed.size===1);
  const client=options.client??commonsClient(options.readToken);
  const clock=options.now??(()=>Math.floor(Date.now()/1000));
  const newer=(next:Checkpoint,prior:Checkpoint)=>next.height>prior.height&&next.timestamp>prior.timestamp&&
    next.epoch===prior.epoch&&next.hash!==prior.hash;
  async function readView(floor?:Checkpoint,finalBlock=false) {
    const at=clock();
    const heads:Checkpoint[]=[];
    const snap=await finalizedSnapshot(client,p,{now:at},clock,{async verifiedHead(){
      const point=await options.commons.verifiedHead();
      if(point)heads.push({...point});
      return point;
    // A publication view is bound to a block the private verifier proved final. QBFT
    // blocks are final, so that block has to stay canonical and fresh. It
    // does not have to stay the head: a block arrives every minute and a
    // publication takes several seconds. The view's own freshness, at most
    // 30 seconds, bounds how late a facet change can be seen.
    }},undefined,finalBlock);
    ensure(snap.point&&(!floor||samePoint(snap.point,floor)||newer(snap.point,floor)));
    const chain=snap.reader.client;
    const [owned,kind]=await Promise.all([
      snap.accountMatches(issuer,p.issuerCustodian),core.readAgentType(chain,p.agentProfileResolver,issuer),
    ]);
    ensure(owned&&kind.type==='service');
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
    const stable=await snap.recheck();
    const exit=clock();
    ensure(exit>=at&&exit<snap.freshUntil&&checked.every(row=>core.issuerKeyFacetValidAt(row.facet,exit)));
    const freshUntil=Math.min(snap.freshUntil,...checked.map(({facet})=>facet.validUntil?
      Math.floor(Date.parse(facet.validUntil)/1000):snap.freshUntil));
    ensure(exit<freshUntil);
    if(!stable){
      // Both points passed QBFT continuity and exact gateway readback.
      // Report only a forward transition. No earlier facet is reusable.
      const next=heads[1];
      ensure(next&&newer(next,snap.point));
      return {moved:next} as const;
    }
    return {moved:undefined,view:structuredClone({checked,point:snap.point,freshUntil})} as const;
  }
  async function publicationView(){
    const result=await readView(undefined,true);
    ensure(!result.moved);
    return result.view;
  }
  // A verifier resolves the same key several times while it checks one
  // credential. The view is bound to a final block and carries its own end
  // of freshness, at most 30 seconds. Inside that time, minus a margin, the
  // same verified view answers again and callers that arrive during a read
  // share it. The publisher's own checks never use this: they read in full.
  async function keptView(){
    const held=options.recent;
    if(!held)return publicationView();
    if(held.view&&clock()<held.view.freshUntil-viewMargin)return structuredClone(held.view);
    if(!held.reading){
      const mine=publicationView().then(view=>{held.view=view;return view;});
      held.reading=mine;
      const clear=()=>{if(held.reading===mine)held.reading=undefined;};
      mine.then(clear,clear);
    }
    return structuredClone(await held.reading);
  }
  // The one holder of the kept view replaces it ahead of its end.
  async function refreshView(){
    ensure(options.recent);
    options.recent.view=await publicationView();
  }
  async function liveness(){
    // The independent public DID read may restart once on a verified
    // transition. Any refusal, missing proof or second change fails closed.
    const first=await readView();
    const result=first.moved?await readView(first.moved):first;
    ensure(!result.moved);
    return result.view.checked;
  }

  // Equality only. No facet data, approval or new deadline is returned.
  // The publisher must retain its original verified view, enforce the
  // shorter publication deadline and repeat the full check at release.
  // The point must still be the canonical block at its height and fresh.
  // The chain may have moved past it.
  async function samePublicationHead(input:Checkpoint) {
    try{
      const point=structuredClone(input);
      ensure(fields(point,'epoch hash height stateRoot timestamp'));
      const start=clock();
      requireFresh(point,start);
      const valid=(at:number)=>facets.every(f=>core.issuerKeyFacetValidAt(f.document.facet,at));
      ensure(valid(start));
      const read=options.headers??commonsHeaders(options.readToken!);
      const [chain,genesis,header,height]=await Promise.all([
        read.chainId(),read.header(0),read.header(point.height),read.height(),
      ]);
      ensure(chain===numberToHex(profile.chainId)&&typeof height==="string"&&/^0x[0-9a-f]+$/.test(height)&&BigInt(height)>=BigInt(point.height));
      const observed=await checkBlock(header,point.height,checkGenesis(genesis),clock());
      const end=clock();
      requireFresh(observed,end);
      return end>=start&&valid(end)&&samePoint(point,observed);
    }catch{return false;}
  }
  return {
    liveness,publicationView,samePublicationHead,refreshView,
    async resolveFacet(keyId:string,context:{issuerDid:string;issuerAddress:Address;kid:string}){
      try {
        ensure(fields(context,'issuerAddress issuerDid kid')&&context.issuerDid===did&&
          context.issuerAddress===issuer&&context.kid===did+'#'+keyId&&keyId===keys['es256-vc-jose']);
        const vc=(await keptView()).checked.find(entry=>entry.keyId===keyId);
        ensure(vc);
        return {ok:true as const,facet:vc.facet};
      }catch{return {ok:false as const,reason:'issuer_key_unresolved' as const};}
    },
  };
}
