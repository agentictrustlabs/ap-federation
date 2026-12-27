// The public configuration identifies the issuer. A private RPC redeems each
// fresh holder proof. A mailbox, delegation or signing key never comes from HTTP.
import {workloadLeases} from './workload-lease.js';
import { createAkcsEs256Signer } from '@agenticprimitives/key-custody';
import {
  credentialDigestOf, issueVcJwt, parseIssuerDidWeb, bitstringStatusEntries,
} from '@agenticprimitives/verifiable-credentials';
import {
  createEmailIssuerBinding, issuerQuery, MailboxChallenges,
  type EmailIssuerConfig, type EmailRequest, type Action, type IssuerProfile, type ReceiptPin,
  type IssuerVault, type IssuerCore, type TemporarySql,
} from '@ap-federation/federated-email';

import type {ChallengeRelease} from './challenge-release.js';

type Custody = EmailIssuerConfig<string>['custody'];
type Akcs = {baseUrl:string;tenantId:string;keyId:string};
type KeyRequest = Akcs & {issuer:string;purpose:'ES256_ISSUE_SHA256'};
type SlotOrigin = Parameters<IssuerCore['createCredentialStatusHistory']>[0];
export interface EmailPins {
  profile:IssuerProfile;
  receipt:ReceiptPin;
  from:string;
  akcs:Akcs;
}

/** Each interface is a private service binding. Only the authority can open
 * the private connection request. Only the vault may allocate or enroll. */
export interface Services {
  EMAIL_ISSUER:string;
  AUTHORITY:{
    redeem(proof:string,action:Action):Promise<EmailRequest|null>;
    confirmedUntil?(request:EmailRequest,action:Action,profile:IssuerProfile,proof:string):Promise<number>;
    current(request:EmailRequest,action:Action,profile:IssuerProfile,proof:string):Promise<boolean>;
    mailbox(request:EmailRequest,proof:string):Promise<{request:string;mailboxVersion:string;address:string}>;
  };
  TRUST:Pick<IssuerCore,'resolveProtectedRole'|'checkIssuanceProfile'>;
  ISSUER_VAULT:IssuerVault & {createCredentialStatusHistory(origin:SlotOrigin):Promise<object>};
  MAIL:{send(input:{from:string;to:string;subject:string;text:string}):Promise<unknown>};
  DELEGATION:Pick<Custody,'issuanceEvidence'|'signConnection'> & {
    workload(access:KeyRequest):Promise<KeyRequest & {token:string;expiresAt:number}>;
  };
  AKCS:{fetch(request:Request):Promise<Response>};
}

function ensure(ok:unknown):asserts ok {
  if (!ok) throw Error('issuer_unavailable');
}

const mailbox = (value:unknown):value is string =>
  typeof value==='string' && value.length<=254 && !/[\r\n,;<>\s]/.test(value) &&
  /^[^@]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(value);

function operatorPins(env:Services) {
  const pins:EmailPins = JSON.parse(env.EMAIL_ISSUER);
  const {akcs,profile,receipt} = pins;
  ensure(['AUTHORITY','TRUST','ISSUER_VAULT','MAIL','DELEGATION','AKCS'].every(k=>env[k as keyof Services]) &&
    mailbox(pins.from) && new URL(akcs.baseUrl).origin===akcs.baseUrl && akcs.baseUrl.startsWith('https://') &&
    [akcs.tenantId,akcs.keyId].every(x=>typeof x==='string' && /^[a-zA-Z0-9._:-]{1,128}$/.test(x)) &&
    [profile.publicKeyJwk,receipt.publicKeyJwk].every(key=>
      Object.keys(key).sort().join(' ')==='crv kty x y' && key.kty==='EC' && key.crv==='P-256' &&
      [key.x,key.y].every(x=>typeof x==='string' && /^[a-zA-Z0-9_-]{43}$/.test(x))) &&
    [profile.rootDigest,profile.frameworkDigest,profile.pins.policyDigest,profile.pins.definitionDigest]
      .every(v=>typeof v==='string' && /^0x(?!0{64}$)[0-9a-f]{64}$/.test(v)));
  return pins;
}

// One per isolate, per delegation binding.
const signingLeases=new WeakMap<object,ReturnType<typeof workloadLeases>>();
function custodyFor(env:Services,pins:EmailPins,now:()=>number):Custody {
  const {profile,akcs} = pins;
  const access:KeyRequest = {...akcs,issuer:profile.account,purpose:'ES256_ISSUE_SHA256'};
  let leased=signingLeases.get(env.DELEGATION);
  if(!leased)signingLeases.set(env.DELEGATION,leased=workloadLeases(now));
  const lease=leased;
  return {
    // A different delegated worker signs only bound connection payloads.
    // The issuer verifies the JWT against its own receipt pin before enrollment.
    signConnection:(receipt,r)=>env.DELEGATION.signConnection(receipt,r),
    issuanceEvidence:(r,claims)=>env.DELEGATION.issuanceEvidence(r,claims),
    async signCredential(issuer,keyId,message,release) {
      ensure(issuer===profile.account && keyId===profile.keyId);
      const signer = await createAkcsEs256Signer({
        baseUrl:akcs.baseUrl,tenantId:akcs.tenantId,
        // One role token serves the key read and the signature. The evidence
        // bound to this exact digest is still required for the signature.
        tokenProvider:()=>lease(access,()=>env.DELEGATION.workload({...access}),(grant,at)=>
          ensure(grant.issuer===issuer && grant.purpose===access.purpose &&
            grant.baseUrl===akcs.baseUrl && grant.tenantId===akcs.tenantId && grant.keyId===akcs.keyId &&
            typeof grant.token==='string' && grant.token.length>0 && Number.isSafeInteger(grant.expiresAt) &&
            grant.expiresAt>at && grant.expiresAt<=at+60_000)),
        fetch:(url,init)=>env.AKCS.fetch(new Request(url,init)),
      },{keyId:akcs.keyId,signingPurpose:access.purpose});
      const point=signer.publicJwk();
      ensure(point.x===profile.publicKeyJwk.x && point.y===profile.publicKeyJwk.y);
      return signer.sign(message,release);
    },
  };
}

export function emailWorker(env:Services, storage:TemporarySql, now:()=>number=Date.now,release?:ChallengeRelease,
  /** Keeps work alive after the response. Without it the work is only started. */
  background:(work:Promise<unknown>)=>void=()=>{}) {
  const pins=operatorPins(env);
  const {profile,receipt}=pins;
  const challenges=new MailboxChallenges(storage);
  // Never share a holder proof between concurrent or retried requests.
  const forRequest=(id:string|null)=>{
    let continuation:ReturnType<ChallengeRelease['open']>|undefined;
    let redeemed='';
    let holder:{action:Action;request:EmailRequest}|undefined;
    let clear:(()=>void)|undefined;
    const store=env.ISSUER_VAULT;
    // Stage names and elapsed time for the operator's live tail. No request data.
    const began=now();
    const trace=(stage:string)=>console.log(JSON.stringify({issuer:'email',stage,ms:now()-began}));
    const vault:IssuerVault={
      read:key=>store.read(key),status:key=>store.status(key),
      async enroll(...args){
        let entry;
        try{entry=await store.enroll(...args);}catch(e){trace('vault_enroll_refused');throw e;}
        // The new credential changes the status inventory. Start publishing
        // the lists now, so that the holder's offer read finds them live.
        // The offer read still checks the published head itself.
        if(entry.sealed)background(store.status(entry.sealed.digest).then(()=>trace('lists_published'),()=>trace('lists_not_published')));
        return entry;
      },
      async reserve(key,r) {
        // The issuer reaches this call only after MailboxChallenges.consume
        // committed the verified OTP, including the authorized resume path.
        ensure(holder&&!clear);
        try{clear=release?.enter(r,{...holder,proof:redeemed,profile},continuation?.run);}
        catch(e){trace('release_enter_refused');throw e;}
        try{return await store.reserve(key,r);}
        catch(e){trace('vault_reserve_refused');throw e;}
      },
    };
    const api=createEmailIssuerBinding<string>({
      now,trace,challenges,profiles:{EmailVerified:profile},emailReceipt:receipt,
      custody:custodyFor(env,pins,now),vaults:{EmailVerified:vault},
      core:{
        credentialDigestOf, issueVcJwt, parseIssuerDidWeb, bitstringStatusEntries,
        checkIssuanceProfile:(...args)=>env.TRUST.checkIssuanceProfile(...args),
        resolveProtectedRole:(...args)=>env.TRUST.resolveProtectedRole(...args),
        createCredentialStatusHistory:origin=>env.ISSUER_VAULT.createCredentialStatusHistory(origin),
      },
      async authorize(proof,action) {
        ensure(typeof proof==='string' && proof.length>0 && proof.length<=16_384 && !/\s/.test(proof));
        const request=await env.AUTHORITY.redeem(proof,action);
        if (!request) return null;
        ensure(Object.keys(request).sort().join(' ')==='audience estate holder limits mailboxVersion origin request subject validUntil' &&
          Object.keys(request.limits).sort().join(' ')==='destination holder source' &&
          new Set([request.request,request.mailboxVersion,request.holder]).size===3);
        holder={action,request};
        if(id) {
          ensure(release);
          continuation=release.open(id,{action,request,proof,profile},now);
        }
        redeemed=proof;
        return request;
      },
      async current(request,action,p) {
        if(!('mailboxVersion' in request))return false;
        const token=continuation?.run.proof()??redeemed;
        const active=await env.AUTHORITY.current(request,action,p,token);
        const latest=continuation?.run.proof();
        return latest&&latest!==token ? env.AUTHORITY.current(request,action,p,latest) : active;
      },
      async sendCode(version,code,request) {
        const recipient=await env.AUTHORITY.mailbox(request,redeemed);
        ensure(request.request===recipient.request && recipient.mailboxVersion===version &&
          version===request.mailboxVersion && request.validUntil>now() && mailbox(recipient.address) &&
          /^[0-9]{8}$/.test(code));
        await env.MAIL.send({
          from:pins.from,to:recipient.address,subject:'Your email verification code',
          text:'Enter '+code+' in Home to verify your email. It expires in five minutes. If you did not request this, ignore this email.',
        });
      },
    });
    return {async fetch(request:Request){
      try{return await api.fetch(request);}finally{clear?.();continuation?.close();}
    }};
  };
  return {async fetch(request:Request){
    // Private binding only. Prepare public endorsements while the estate signs.
    // No proof, mailbox, challenge, decision or authority crosses this path.
    // Trust enforces its own audience pin and rechecks the live revision each time.
    if (request.url === 'https://issuers.internal/prepare-email') {
      const audience=request.headers.get('x-ap-audience');
      if(request.method==='POST' && !request.body && audience && /^0x[0-9a-f]{40}$/.test(audience)) {
        try {
          await env.TRUST.resolveProtectedRole('EmailVerified',issuerQuery('EmailVerified',profile,audience,Math.floor(now()/1000)));
        } catch { /* The authenticated operation must run its own full checks. */ }
      }
      return new Response(null,{status:204,headers:{'cache-control':'no-store'}});
    }
    const id=request.headers.get('x-ap-continuation');
    if(request.url==='https://issuers.internal/continue-email') {
      const finish=(status:number)=>new Response(null,{status,headers:{'cache-control':'no-store'}});
      try {
        ensure(id&&release&&request.method==='POST'&&request.body&&
          request.headers.get('content-type')==='application/json');
        const reader=request.body.getReader();
        const decoder=new TextDecoder('utf-8',{fatal:true});
        let data='',size=0;
        for(;;){
          const part=await reader.read();
          if(part.done)break;
          size+=part.value.length;
          if(size>17000){await reader.cancel();return finish(403);}
          data+=decoder.decode(part.value,{stream:true});
        }
        const body=JSON.parse(data+decoder.decode());
        ensure(Object.keys(body).join(' ')==='proof'&&typeof body.proof==='string'&&
          /^[^\s]{1,16384}$/.test(body.proof));
        return finish(await release.renew(id,body.proof,env.AUTHORITY)?204:403);
      }catch{return finish(403);}
    }
    if(id!==null && (!id||!['https://issuers.internal/confirm','https://issuers.internal/resume'].includes(request.url)))
      return new Response(null,{status:403,headers:{'cache-control':'no-store'}});
    return forRequest(id).fetch(request);
  }};

}
