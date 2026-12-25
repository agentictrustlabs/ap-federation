// Spec 464 §§3–4. Issuer-side verification for the naming station. Only the
// estate's custodian can sign the holder intent; this side checks it, asks the
// estate whether it still stands, and consumes its nonce. It also keeps the
// enrolment pointers: operation id → public chain coordinates. A pointer is
// never evidence. `settled` hands it to the reader, which checks the chain.
import {jwtVerify} from 'jose';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {nameEnrolment,type Hex,type IssuerProfile,type MemberRequest,type NameRequest,type Registration,type TemporarySql} from '@ap-federation/federated-email';
import {validatePins,type AuthorityPins} from './authority.js';
import {memberRequestDigest,verifyMemberHolder,type MemberAction,type MemberAttestation,type MemberHolderRequest} from './member-authority.js';

export type NameOperation='enrol'|'registered'|'offer';
export interface NameAction { operation:NameOperation; purpose:'name.register'; issuer:string; reference:string }
type Binding=NameRequest;
export interface NameHolderRequest {
  binding:Binding;
  action:NameAction;
  /** The shape Home's holder core signs for every issuer proof. `delegationDigest`
   * commits to the estate's private evidence of current custody of the subject. */
  authorization:{decision:'match';intentDigest:string;consentDigest:string;delegationDigest:string;validUntil:number};
  expiresAt:number;
  nonce:string;
}
/** The estate resolves the session, consent and current custody of the
 * subject independently, for this exact proof. No mailbox is involved. */
export interface NameHolderRelease {
  inspect(proof:NameHolderRequest|MemberHolderRequest):Promise<{proofDigest:string;validUntil:number}|null>;
}
/** Spec 465 §4. Present, this authority also verifies member proofs for the
 * naming issuer's second type. Its profile has its own digest. */
export interface MemberApproval { profileDigest:string }
function ensure(ok:unknown):asserts ok {if(!ok) throw Error('holder_unavailable');}
const exact=(x:object,fields:string)=>x && Object.keys(x).sort().join(' ')===fields;
const hash=(s:unknown):s is Hex=>typeof s==='string' && /^0x(?!0{64}$)[a-f0-9]{64}$/.test(s);
const addr=(s:unknown):s is Hex=>typeof s==='string' && /^0x(?!0{40}$)[a-f0-9]{40}$/.test(s);
const opaque=(s:unknown)=>typeof s==='string' && /^[a-zA-Z0-9_-]{22,128}$/.test(s);
const uuid=(s:unknown)=>typeof s==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(s);
const time=(v:unknown):v is number=>Number.isSafeInteger(v)&&(v as number)>0;
const label=(s:unknown)=>typeof s==='string' && /^[a-z0-9][a-z0-9-]{0,62}\.me$/.test(s);
const normalized=(action:NameAction)=>{
  const {operation,purpose,issuer,reference}=action;
  ensure(purpose==='name.register'&&addr(issuer)&&
    (operation==='offer'?uuid(reference):(operation==='enrol'||operation==='registered')&&hash(reference)));
  return {operation,purpose,issuer,reference};
};

export async function verifyNameHolder(proof:string,pins:AuthorityPins,action:NameAction,now:number) {
  validatePins(pins);
  ensure(time(now)&&typeof proof==='string'&&proof.length<=16384&&/^[\w-]+\.[\w-]+\.[\w-]+$/.test(proof));
  const {payload,protectedHeader}=await jwtVerify(proof,pins.publicKeyJwk,{
    algorithms:['ES256'],issuer:pins.origin,audience:pins.issuer,typ:'ap-name-holder+jwt',
    requiredClaims:['iat','exp','sub','jti'],currentDate:new Date(now),
  });
  // Spec 463 §3.4: `nbf`/`exp` bound the token; no `iat <= now` comparison across machines.
  ensure(exact(protectedHeader,'alg kid typ')&&protectedHeader.kid===pins.kid&&
    exact(payload,'aud exp iat iss jti request sub')&&payload.aud===pins.issuer&&
    time(payload.iat)&&time(payload.exp)&&payload.exp-payload.iat<=31);
  const req=payload.request as NameHolderRequest;
  ensure(exact(req,'action authorization binding expiresAt nonce')&&
    req.nonce===payload.jti&&opaque(req.nonce)&&time(req.expiresAt)&&req.expiresAt>now&&
    req.expiresAt<=now+30000&&Math.ceil(req.expiresAt/1000)===payload.exp);
  const {binding:b,authorization:a}=req;
  ensure(exact(b,'audience estate holder name operationId origin quoteDigest request subject validUntil')&&
    b.estate===pins.estate&&b.origin===pins.origin&&b.audience===pins.audience&&
    b.subject===payload.sub&&b.subject.startsWith('eip155:'+pins.chainId+':')&&
    b.subject.split(':').length===3&&addr(b.subject.split(':')[2])&&
    opaque(b.request)&&opaque(b.holder)&&b.request!==b.holder&&hash(b.operationId)&&hash(b.quoteDigest)&&label(b.name)&&
    time(b.validUntil)&&b.validUntil>=req.expiresAt&&b.validUntil<=now+3600000);
  const wanted=normalized(action);
  ensure(action.issuer===pins.issuer.split(':')[2]&&digest(req.action)===digest(wanted)&&
    (wanted.operation==='offer'||wanted.reference===b.operationId));
  const {subject,estate,origin,audience,operationId}=b;
  // Home's intent for a name proof. The rest of the binding is under the same signature.
  const intent={scope:{subject,estate,origin,audience},operation:'proof',operationId,action:wanted};
  ensure(exact(a,'consentDigest decision delegationDigest intentDigest validUntil')&&a.decision==='match'&&
    hash(a.consentDigest)&&hash(a.delegationDigest)&&a.intentDigest===digest(intent)&&
    time(a.validUntil)&&a.validUntil>=req.expiresAt);
  return req;
}

const pack=(r:Registration)=>JSON.stringify(r,(_,v)=>typeof v==='bigint'?{$n:v.toString()}:v);
const unpack=(s:string)=>JSON.parse(s,(_,v)=>v&&typeof v==='object'&&typeof v.$n==='string'&&Object.keys(v).length===1?BigInt(v.$n):v) as Registration;

export function createNameAuthority(pins:AuthorityPins,release:NameHolderRelease,db:TemporarySql,now=Date.now,member?:MemberApproval) {
  validatePins(pins);
  if(member!==undefined) ensure(exact(member,'profileDigest')&&hash(member.profileDigest)&&member.profileDigest!==pins.profileDigest);
  db.sql.exec('CREATE TABLE IF NOT EXISTS name_proof (nonce TEXT PRIMARY KEY, binding TEXT NOT NULL, expires INTEGER NOT NULL)');
  db.sql.exec('CREATE INDEX IF NOT EXISTS name_proof_expiry ON name_proof(expires)');
  db.sql.exec('CREATE TABLE IF NOT EXISTS name_enrolment (operation TEXT PRIMARY KEY, subject TEXT NOT NULL, quote TEXT NOT NULL, registration TEXT NOT NULL, at INTEGER NOT NULL)');
  // What this authority itself verified for a member proof: the subject and
  // the private request a reservation's digest commits to. The issuer vault
  // reads it directly and never takes the issuing Worker's word for it.
  db.sql.exec('CREATE TABLE IF NOT EXISTS member_proof (nonce TEXT PRIMARY KEY, request TEXT NOT NULL, operation TEXT NOT NULL, record TEXT NOT NULL, expires INTEGER NOT NULL)');
  db.sql.exec('CREATE INDEX IF NOT EXISTS member_proof_request ON member_proof(request,operation)');
  async function check(token:string,action:NameAction|MemberAction,stage:'redeem'|'current',expected?:NameRequest|MemberRequest) {
    // One purpose, one verifier. Any other purpose fails the name verifier.
    const membership=action.purpose==='estate.member';
    if(membership) ensure(member);
    const proof=membership?await verifyMemberHolder(token,pins,action,now()):await verifyNameHolder(token,pins,action as NameAction,now());
    const proofDigest=digest(proof);
    const live=await release.inspect(structuredClone(proof));
    ensure(live&&live.proofDigest===proofDigest&&time(live.validUntil)&&live.validUntil>now());
    const request=proof.binding;
    ensure(!expected||digest(request)===digest(expected));
    const nonce=digest({origin:pins.origin,kid:pins.kid,nonce:proof.nonce});
    const binding=digest({proofDigest,request,profile:pins.profileDigest});
    db.transactionSync(()=>{
      const at=now();
      ensure(at<proof.expiresAt&&at<live.validUntil);
      db.sql.exec('DELETE FROM name_proof WHERE expires<=?',at);
      const rows=db.sql.exec('SELECT binding FROM name_proof WHERE nonce=?',nonce).toArray();
      if(stage==='redeem'){
        ensure(rows.length===0);
        db.sql.exec('INSERT INTO name_proof VALUES (?,?,?)',nonce,binding,proof.expiresAt);
        db.sql.exec('DELETE FROM member_proof WHERE expires<=?',at);
        if(membership&&proof.action.operation==='member'){
          const b=request as MemberRequest;
          const record:Omit<MemberAttestation,'freshUntil'>={subject:b.subject,validUntil:b.validUntil,
            binding:{request:b.request,holder:b.holder,estate:b.estate,origin:b.origin,audience:b.audience}};
          db.sql.exec('INSERT INTO member_proof VALUES (?,?,?,?,?)',nonce,memberRequestDigest(b),b.operationId,
            JSON.stringify(record),Math.min(proof.expiresAt,live.validUntil));
        }
      } else ensure(rows.length===1&&rows[0]?.binding===binding);
    });
    return {request,until:Math.min(proof.expiresAt,live.validUntil)};
  }
  const issuer=pins.issuer.split(':')[2]!;
  return {
    /** Record where the chain holds this registration. The ids must be the
     * ones the coordinates produce, and the subject must be the named owner. */
    async enrol(token:string,registration:Registration) {
      try {
        const act=registration.origin;
        ensure(act&&label(registration.name)&&addr(registration.owner)&&addr(registration.registry)&&
          hash(registration.transactionHash)&&hash(registration.blockHash)&&hash(act.originTx)&&hash(act.originBlockHash)&&hash(act.message)&&
          [registration.epoch,registration.blockNumber,act.originBlockNumber].every(n=>typeof n==='bigint'&&n>=0n&&n<=BigInt(Number.MAX_SAFE_INTEGER))&&
          [registration.chainId,registration.logIndex,act.originChainId,act.paidLogIndex].every(n=>Number.isSafeInteger(n)&&n>=0));
        const ids=nameEnrolment(digest,registration);
        const request=(await check(token,{operation:'enrol',purpose:'name.register',issuer,reference:ids.operationId},'redeem')).request as NameRequest;
        ensure(request.operationId===ids.operationId&&request.quoteDigest===ids.quoteDigest&&request.name===registration.name&&
          request.subject==='eip155:'+act.originChainId+':'+registration.owner);
        db.transactionSync(()=>{
          const rows=db.sql.exec('SELECT subject,quote FROM name_enrolment WHERE operation=?',ids.operationId).toArray();
          if(rows.length===0) db.sql.exec('INSERT INTO name_enrolment VALUES (?,?,?,?,?)',ids.operationId,request.subject,ids.quoteDigest,pack(registration),now());
          else ensure(rows[0]?.subject===request.subject&&rows[0]?.quote===ids.quoteDigest);
        });
        return {state:'enrolled',operationId:ids.operationId} as const;
      } catch { return {state:'refused'} as const; }
    },
    async settled(operationId:Hex) {
      const rows=db.sql.exec('SELECT subject,quote,registration FROM name_enrolment WHERE operation=?',operationId).toArray();
      const row=rows[0];
      if(rows.length!==1||!row) return null;
      return {operationId,quoteDigest:row.quote as Hex,subject:row.subject as string,registration:unpack(row.registration as string)};
    },
    async redeem(token:string,action:NameAction|MemberAction) {
      try{return (await check(token,action,'redeem')).request;}catch{return null;}
    },
    /** The time until which the estate stands behind this redeemed proof, or 0. */
    async confirmedUntil(request:NameRequest|MemberRequest,action:NameAction|MemberAction,profile:IssuerProfile,token:string) {
      try {
        // Each type has its own profile and its digest is pinned here.
        const wanted=action.purpose==='estate.member'?member?.profileDigest:pins.profileDigest;
        ensure(wanted&&profile.account===pins.issuer&&digest(profile)===wanted);
        return (await check(token,action,'current',request)).until;
      }catch{return 0;}
    },
    async current(request:NameRequest|MemberRequest,action:NameAction|MemberAction,profile:IssuerProfile,token:string) {
      return await this.confirmedUntil(request,action,profile,token)>now();
    },
    /** Spec 465 §4. The record of a member proof this authority verified and
     * redeemed for `member`, while that proof is live. The newest one answers.
     * It names the subject and the request; it is never a proof and grants nothing. */
    async attested(ref:{requestDigest:string;operationId:string}):Promise<MemberAttestation|null> {
      try {
        ensure(member&&exact(ref,'operationId requestDigest')&&hash(ref.requestDigest)&&hash(ref.operationId));
        const at=now();
        const rows=db.sql.exec('SELECT record,expires FROM member_proof WHERE request=? AND operation=? AND expires>? ORDER BY expires DESC LIMIT 1',
          ref.requestDigest,ref.operationId,at).toArray();
        const row=rows[0];
        if(!row) return null;
        const record=JSON.parse(row.record as string) as Omit<MemberAttestation,'freshUntil'>;
        const freshUntil=Number(row.expires);
        ensure(time(freshUntil)&&at<freshUntil&&time(record.validUntil)&&record.validUntil>at&&
          record.binding.request===ref.operationId&&
          memberRequestDigest({subject:record.subject,...record.binding,operationId:ref.operationId as Hex})===ref.requestDigest);
        return {...record,freshUntil};
      }catch{return null;}
    },
  };
}
