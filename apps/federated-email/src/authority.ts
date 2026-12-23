// Private issuer-side verification. Only the estate's custodian can sign the
// holder intent. The issuer independently checks it and consumes its nonce.
import {jwtVerify,type JWK} from 'jose';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {validConnection,type Action,type EmailRequest,type TemporarySql} from '@ap-federation/federated-email';
import type {Services} from './worker.js';

type Binding=Omit<EmailRequest,'limits'>;
export interface HolderRequest {
  binding:Binding;
  action:Action;
  authorization:{
    decision:'match';intentDigest:string;consentDigest:string;delegationDigest:string;validUntil:number;
  };
  expiresAt:number;
  nonce:string;
}
export interface AuthorityPins {
  origin:string;estate:string;chainId:number;audience:string;
  issuer:string;profileDigest:string;kid:string;publicKeyJwk:JWK;
}
// The estate resolves the exact consent, session, vault revision and scoped
// delegation independently. Bucket handles are stable, private and derived at
// the server. An address is available only at the point of authorized delivery.
export interface HolderRelease {
  inspect(proof:HolderRequest):Promise<{
    proofDigest:string;validUntil:number;limits:EmailRequest['limits'];
  }|null>;
  deliver(proof:HolderRequest):Promise<{
    proofDigest:string;request:string;mailboxVersion:string;address:string;
  }>;
}
function ensure(ok:unknown):asserts ok {if(!ok) throw Error('holder_unavailable');}
const exact=(x:object,fields:string)=>x && Object.keys(x).sort().join(' ')===fields;
const hash=(s:string)=>typeof s==='string' && /^0x(?!0{64}$)[a-f0-9]{64}$/.test(s);
const addr=(s:string)=>typeof s==='string' && /^0x(?!0{40}$)[a-f0-9]{40}$/.test(s);
const opaque=(s:unknown)=>typeof s==='string' && /^[a-zA-Z0-9_-]{22,128}$/.test(s);
const time=(v:number)=>Number.isSafeInteger(v)&&v>0;
const normalized=(action:Action)=>{
  const {operation,purpose,issuer,challenge,reference}=action;
  ensure(purpose==='email.connect'&&addr(issuer));
  const base={operation,purpose,issuer};
  if(operation==='send') return base;
  if(operation==='resume'||operation==='confirm'){ensure(opaque(challenge));return {...base,challenge};}
  ensure((operation==='offer'||operation==='receipt')&&opaque(reference));
  return {...base,reference};
};
export function validatePins(p:AuthorityPins) {
  const k=p.publicKeyJwk;
  ensure(exact(p,'audience chainId estate issuer kid origin profileDigest publicKeyJwk')&&
    new URL(p.origin).origin===p.origin && p.origin.startsWith('https://') &&
    /^[a-z][a-z0-9-]{1,62}$/.test(p.estate)&&time(p.chainId)&&addr(p.audience)&&
    /^eip155:[1-9][0-9]*:0x[0-9a-f]{40}$/.test(p.issuer)&&addr(p.issuer.split(':')[2]!)&&
    p.issuer.split(':')[2]!==p.audience&&hash(p.profileDigest)&&/^[a-zA-Z0-9._:-]{1,128}$/.test(p.kid)&&
    exact(k,'crv kty x y')&&k.kty==='EC'&&k.crv==='P-256'&&
    [k.x,k.y].every(v=>typeof v==='string'&&/^[a-zA-Z0-9_-]{43}$/.test(v)));
}
export async function verifyHolder(proof:string,pins:AuthorityPins,action:Action,now:number) {
  validatePins(pins);
  ensure(time(now)&&typeof proof==='string'&&proof.length<=16384&&/^[\w-]+\.[\w-]+\.[\w-]+$/.test(proof));
  const {payload,protectedHeader}=await jwtVerify(proof,pins.publicKeyJwk,{
    algorithms:['ES256'],issuer:pins.origin,audience:pins.issuer,typ:'ap-email-holder+jwt',
    requiredClaims:['iat','exp','sub','jti'],currentDate:new Date(now),
  });
  ensure(exact(protectedHeader,'alg kid typ')&&protectedHeader.kid===pins.kid&&
    protectedHeader.typ==='ap-email-holder+jwt'&&exact(payload,'aud exp iat iss jti request sub')&&
    payload.aud===pins.issuer&&time(payload.iat!)&&time(payload.exp!)&&
    payload.iat!*1000<=now&&payload.exp!-payload.iat!<=31);
  const req=payload.request as HolderRequest;
  ensure(exact(req,'action authorization binding expiresAt nonce')&&
    req.nonce===payload.jti&&opaque(req.nonce)&&time(req.expiresAt)&&req.expiresAt>now&&
    req.expiresAt<=now+30000&&Math.ceil(req.expiresAt/1000)===payload.exp);
  const {binding:b,authorization:a}=req;
  ensure(exact(b,'audience estate holder mailboxVersion origin request subject validUntil')&&
    b.estate===pins.estate&&b.origin===pins.origin&&b.audience===pins.audience&&
    b.subject===payload.sub&&b.subject.startsWith('eip155:'+pins.chainId+':')&&
    b.subject.split(':').length===3&&addr(b.subject.split(':')[2]!)&&
    [b.request,b.holder,b.mailboxVersion].every(opaque)&&
    new Set([b.request,b.holder,b.mailboxVersion]).size===3&&time(b.validUntil)&&
    b.validUntil>=req.expiresAt&&b.validUntil<=now+3600000);
  const wanted=normalized(action);
  ensure(action.issuer===pins.issuer.split(':')[2]&&digest(action)===digest(wanted)&&digest(req.action)===digest(wanted));
  const {subject,estate,origin,audience,request,holder,mailboxVersion}=b;
  const intent={operation:'proof',scope:{subject,estate,origin,audience},connection:{request,holder,mailboxVersion},action:wanted};
  ensure(exact(a,'consentDigest decision delegationDigest intentDigest validUntil')&&a.decision==='match'&&
    hash(a.consentDigest)&&hash(a.delegationDigest)&&a.intentDigest===digest(intent)&&
    time(a.validUntil)&&a.validUntil>=req.expiresAt);
  return req;
}

export function createEmailAuthority(pins:AuthorityPins,release:HolderRelease,db:TemporarySql,now=Date.now):Services['AUTHORITY'] {
  validatePins(pins);
  db.sql.exec('CREATE TABLE IF NOT EXISTS email_proof (nonce TEXT PRIMARY KEY, binding TEXT NOT NULL, expires INTEGER NOT NULL, delivered INTEGER NOT NULL)');
  db.sql.exec('CREATE INDEX IF NOT EXISTS email_proof_expiry ON email_proof(expires)');
  async function check(token:string,action:Action,stage:'redeem'|'current'|'mailbox',expected?:EmailRequest) {
    const proof=await verifyHolder(token,pins,action,now());
    const proofDigest=digest(proof);
    const live=await release.inspect(structuredClone(proof));
    ensure(live&&live.proofDigest===proofDigest&&time(live.validUntil)&&live.validUntil>now()&&
      exact(live.limits,'destination holder source')&&new Set(Object.values(live.limits)).size===3);
    const request={...proof.binding,limits:live.limits};
    ensure(validConnection(request,now())&&(!expected||digest(request)===digest(expected)));
    // Track the nonce independently of the signature. Neither SQL nor logs
    // need a mailbox, principal, raw token, code or reusable consent record.
    const nonce=digest({origin:pins.origin,kid:pins.kid,nonce:proof.nonce});
    const binding=digest({proofDigest,request,profile:pins.profileDigest});
    db.transactionSync(()=>{
      const at=now();
      ensure(at<proof.expiresAt&&at<live.validUntil);
      db.sql.exec('DELETE FROM email_proof WHERE expires<=?',at);
      const rows=db.sql.exec('SELECT binding,delivered FROM email_proof WHERE nonce=?',nonce).toArray();
      if(stage==='redeem'){
        ensure(rows.length===0);
        db.sql.exec('INSERT INTO email_proof VALUES (?,?,?,0)',nonce,binding,proof.expiresAt);
      } else {
        ensure(rows.length===1&&rows[0]?.binding===binding);
        if(stage==='mailbox'){
          ensure(rows[0]!.delivered===0&&proof.action.operation==='send');
          db.sql.exec('UPDATE email_proof SET delivered=1 WHERE nonce=?',nonce);
        }
      }
    });
    return {request,proof,proofDigest,until:Math.min(live.validUntil,proof.expiresAt)};
  }
  return {
    async redeem(token,action) {
      try{return (await check(token,action,'redeem')).request;}catch{return null;}
    },
    async confirmedUntil(request,action,profile,token) {
      try {
        ensure((action.operation==='confirm'||action.operation==='resume')&&
          profile.account===pins.issuer&&digest(profile)===pins.profileDigest);
        return (await check(token,action,'current',request)).until;
      }catch{return 0;}
    },
    async current(request,action,profile,token) {
      try {
        ensure(profile.account===pins.issuer&&digest(profile)===pins.profileDigest);
        await check(token,action,'current',request);
        return true;
      }catch{return false;}
    },
    async mailbox(request,token) {
      try {
        const action:Action={issuer:pins.issuer.split(':')[2]!,purpose:'email.connect',operation:'send'};
        const {proof,proofDigest,until}=await check(token,action,'mailbox',request);
        const delivery=await release.deliver(proof);
        ensure(now()<until&&delivery.proofDigest===proofDigest&&delivery.request===request.request&&
          delivery.mailboxVersion===request.mailboxVersion);
        return {request:request.request,mailboxVersion:request.mailboxVersion,address:delivery.address};
      }catch{throw Error('holder_unavailable');}
    },
  };
}
