// Spec 465 §4. Issuer-side verification of the estate's attestation that an
// agent is its member. The proof is signed by the same estate key, in the
// same envelope, as a name proof. It differs in the binding: there is no
// name, quote or chain coordinate, and the operation id is a function of the
// subject, the estate and its origin that this side recomputes.
import {jwtVerify} from 'jose';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {memberOperation,type Hex,type MemberRequest} from '@ap-federation/federated-email';
import {validatePins,type AuthorityPins} from './authority.js';

/** `member` reserves, signs and enrols. `offer` reads the sealed credential.
 * The reference of `member` is the operation id. A caller that does not know
 * it yet leaves it out and this side requires the recomputed one. */
export interface MemberAction { operation:'member'|'offer'; purpose:'estate.member'; issuer:string; reference?:string }
export interface MemberHolderRequest {
  binding:MemberRequest;
  action:{operation:'member'|'offer';purpose:'estate.member';issuer:string;reference:string};
  authorization:{decision:'match';intentDigest:string;consentDigest:string;delegationDigest:string;validUntil:number};
  expiresAt:number;
  nonce:string;
}
/** The authority's own record of a redeemed member proof. Never a proof. */
export interface MemberAttestation {
  subject:string;validUntil:number;freshUntil:number;
  binding:{request:string;holder:string;estate:string;origin:string;audience:string};
}
function ensure(ok:unknown):asserts ok {if(!ok) throw Error('holder_unavailable');}
const exact=(x:object,fields:string)=>x && Object.keys(x).sort().join(' ')===fields;
const hash=(s:unknown):s is Hex=>typeof s==='string' && /^0x(?!0{64}$)[a-f0-9]{64}$/.test(s);
const addr=(s:unknown):s is Hex=>typeof s==='string' && /^0x(?!0{40}$)[a-f0-9]{40}$/.test(s);
const opaque=(s:unknown)=>typeof s==='string' && /^[a-zA-Z0-9_-]{22,128}$/.test(s);
const uuid=(s:unknown)=>typeof s==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(s);
const time=(v:unknown):v is number=>Number.isSafeInteger(v)&&(v as number)>0;
export const memberBinding='audience estate holder operationId origin request subject validUntil';
/** What a member reservation's request digest commits to. No validity, no name. */
export const memberRequestDigest=(b:Pick<MemberRequest,'subject'|'request'|'holder'|'origin'|'audience'|'estate'|'operationId'>)=>
  digest({subject:b.subject,request:b.request,holder:b.holder,origin:b.origin,audience:b.audience,estate:b.estate,operationId:b.operationId});

export async function verifyMemberHolder(proof:string,pins:AuthorityPins,action:MemberAction,now:number) {
  validatePins(pins);
  ensure(time(now)&&typeof proof==='string'&&proof.length<=16384&&/^[\w-]+\.[\w-]+\.[\w-]+$/.test(proof));
  const {payload,protectedHeader}=await jwtVerify(proof,pins.publicKeyJwk,{
    algorithms:['ES256'],issuer:pins.origin,audience:pins.issuer,typ:'ap-name-holder+jwt',
    requiredClaims:['iat','exp','sub','jti'],currentDate:new Date(now),
  });
  ensure(exact(protectedHeader,'alg kid typ')&&protectedHeader.kid===pins.kid&&
    exact(payload,'aud exp iat iss jti request sub')&&payload.aud===pins.issuer&&
    time(payload.iat)&&time(payload.exp)&&payload.exp-payload.iat<=31);
  const req=payload.request as MemberHolderRequest;
  ensure(exact(req,'action authorization binding expiresAt nonce')&&
    req.nonce===payload.jti&&opaque(req.nonce)&&time(req.expiresAt)&&req.expiresAt>now&&
    req.expiresAt<=now+30000&&Math.ceil(req.expiresAt/1000)===payload.exp);
  const {binding:b,authorization:a}=req;
  // The estate, origin and audience are this station's pins for that estate,
  // and the subject is an agent on the estate's own chain.
  ensure(exact(b,memberBinding)&&
    b.estate===pins.estate&&b.origin===pins.origin&&b.audience===pins.audience&&
    typeof b.subject==='string'&&b.subject===payload.sub&&b.subject.startsWith('eip155:'+pins.chainId+':')&&
    b.subject.split(':').length===3&&addr(b.subject.split(':')[2])&&
    hash(b.operationId)&&b.request===b.operationId&&opaque(b.holder)&&b.holder!==b.request&&
    b.operationId===memberOperation(digest,{subject:b.subject,estate:b.estate,origin:b.origin})&&
    time(b.validUntil)&&b.validUntil>=req.expiresAt&&b.validUntil<=now+3600000);
  const {operation,purpose,issuer,reference}=action;
  ensure(purpose==='estate.member'&&addr(issuer)&&issuer===pins.issuer.split(':')[2]&&
    (operation==='offer'?uuid(reference):operation==='member'&&(reference===undefined||reference===b.operationId)));
  const wanted={operation,purpose,issuer,reference:operation==='member'?b.operationId:reference as string};
  ensure(exact(req.action,'issuer operation purpose reference')&&digest(req.action)===digest(wanted));
  const {subject,estate,origin,audience,operationId}=b;
  const intent={scope:{subject,estate,origin,audience},operation:'proof',operationId,action:wanted};
  ensure(exact(a,'consentDigest decision delegationDigest intentDigest validUntil')&&a.decision==='match'&&
    hash(a.consentDigest)&&hash(a.delegationDigest)&&a.intentDigest===digest(intent)&&
    time(a.validUntil)&&a.validUntil>=req.expiresAt);
  return req;
}
