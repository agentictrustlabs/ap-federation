// Spec 464 §4. The naming station's private composition root. It has no
// mailbox, code or connection receipt. A holder proof is redeemed by a private
// RPC; the registration is read from two chains by another; the signing key
// stays in custody and signs only under evidence bound to one credential.
import { createAkcsEs256Signer } from '@agenticprimitives/key-custody';
import {
  credentialDigestOf, issueVcJwt, parseIssuerDidWeb, bitstringStatusEntries,
} from '@agenticprimitives/verifiable-credentials';
import {
  createNameIssuerBinding, issuerQuery,
  type NameIssuerConfig, type NameRequest, type MemberRequest, type Action, type Hex, type IssuerProfile,
  type IssuerVault, type IssuerCore, type Registration,
} from '@ap-federation/federated-email';
import type {NameAction} from './name-authority.js';
import {memberBinding,type MemberAction,type MemberAttestation} from './member-authority.js';
import {memberLifetimeSeconds} from './member-station.js';
import type {NameRelease} from './name-release.js';

type Custody = NameIssuerConfig<string>['custody'];
type Akcs = {baseUrl:string;tenantId:string;keyId:string};
type KeyRequest = Akcs & {issuer:string;purpose:'ES256_ISSUE_SHA256'};
type SlotOrigin = Parameters<IssuerCore['createCredentialStatusHistory']>[0];
export interface NamePins { profile:IssuerProfile; akcs:Akcs }
/** Spec 465 §4. The member type's profile. The key and its custody are the naming issuer's. */
export interface MemberPins { profile:IssuerProfile }

/** Each interface is a private service binding. */
export interface NameServices {
  NAME_ISSUER:string;
  /** Spec 465 §4. Absent, this station issues names only. */
  MEMBER_ISSUER?:string;
  AUTHORITY:{
    enrol(proof:string,registration:Registration):Promise<{state:'enrolled';operationId:Hex}|{state:'refused'}>;
    settled(operationId:Hex):Promise<{operationId:Hex;quoteDigest:Hex;subject:string;registration:Registration}|null>;
    redeem(proof:string,action:NameAction|MemberAction):Promise<NameRequest|MemberRequest|null>;
    current(request:NameRequest|MemberRequest,action:NameAction|MemberAction,profile:IssuerProfile,proof:string):Promise<boolean>;
    confirmedUntil(request:NameRequest|MemberRequest,action:NameAction|MemberAction,profile:IssuerProfile,proof:string):Promise<number>;
    /** The authority's own record of a redeemed member proof. Read by the issuer vault. */
    attested(ref:{requestDigest:string;operationId:string}):Promise<MemberAttestation|null>;
  };
  /** Reads both chains at blocks their consensus proved final (name-registration.ts). */
  REGISTRATIONS:Pick<IssuerCore,'verifyNameRegistration'> & {
    locateName(name:string,subject:{chainId:number;account:Hex},standBy?:boolean):Promise<Registration|null>;
  };
  TRUST:Pick<IssuerCore,'resolveProtectedRole'|'checkIssuanceProfile'>;
  ISSUER_VAULT:IssuerVault & {createCredentialStatusHistory(origin:SlotOrigin):Promise<object>;ready?():Promise<void>};
  DELEGATION:Pick<Custody,'issuanceEvidence'> & {
    workload(access:KeyRequest):Promise<KeyRequest & {token:string;expiresAt:number}>;
  };
  AKCS:{fetch(request:Request):Promise<Response>};
}

function ensure(ok:unknown):asserts ok {
  if (!ok) throw Error('issuer_unavailable');
}
const hash=(v:unknown):v is Hex=>typeof v==='string' && /^0x(?!0{64}$)[0-9a-f]{64}$/.test(v);
const address=(v:unknown):v is Hex=>typeof v==='string' && /^0x(?!0{40}$)[0-9a-f]{40}$/.test(v);
const count=(v:unknown)=>typeof v==='string' && /^(0|[1-9][0-9]{0,15})$/.test(v);
const index=(v:unknown):v is number=>Number.isSafeInteger(v) && (v as number)>=0;

function operatorPins(env:NameServices) {
  const pins:NamePins = JSON.parse(env.NAME_ISSUER);
  const {akcs,profile} = pins;
  const key=profile.publicKeyJwk;
  ensure(['AUTHORITY','REGISTRATIONS','TRUST','ISSUER_VAULT','DELEGATION','AKCS'].every(k=>env[k as keyof NameServices]) &&
    Object.keys(pins).sort().join(' ')==='akcs profile' &&
    new URL(akcs.baseUrl).origin===akcs.baseUrl && akcs.baseUrl.startsWith('https://') &&
    [akcs.tenantId,akcs.keyId].every(x=>typeof x==='string' && /^[a-zA-Z0-9._:-]{1,128}$/.test(x)) &&
    Object.keys(key).sort().join(' ')==='crv kty x y' && key.kty==='EC' && key.crv==='P-256' &&
    [key.x,key.y].every(x=>typeof x==='string' && /^[a-zA-Z0-9_-]{43}$/.test(x)) &&
    [profile.rootDigest,profile.frameworkDigest,profile.pins.policyDigest,profile.pins.definitionDigest].every(hash));
  return pins;
}

/** The member profile is the naming issuer's second type: its account, DID,
 * key and lists are the naming profile's, its definition and grant are its own. */
function memberPins(env:NameServices,naming:IssuerProfile):MemberPins|undefined {
  if(env.MEMBER_ISSUER===undefined)return undefined;
  const pins:MemberPins=JSON.parse(env.MEMBER_ISSUER);
  const p=pins.profile;
  ensure(Object.keys(pins).join(' ')==='profile' && p && typeof p==='object' &&
    Object.keys(p).sort().join(' ')===Object.keys(naming).sort().join(' ') &&
    p.account===naming.account && p.did===naming.did && p.keyId===naming.keyId &&
    credentialDigestOf(p.publicKeyJwk)===credentialDigestOf(naming.publicKeyJwk) &&
    p.revocationList===naming.revocationList && p.suspensionList===naming.suspensionList && p.tokenList===naming.tokenList &&
    p.frameworkDigest===naming.frameworkDigest && p.lifetimeSeconds===memberLifetimeSeconds &&
    typeof p.typeId==='string' && p.typeId!==naming.typeId &&
    [p.rootDigest,p.frameworkDigest,p.pins.policyDigest,p.pins.definitionDigest].every(hash) &&
    p.rootDigest!==naming.rootDigest && p.pins.definitionDigest!==naming.pins.definitionDigest &&
    p.pins.policyDigest!==naming.pins.policyDigest);
  return pins;
}

function custodyFor(env:NameServices,pins:NamePins,now:()=>number):Custody {
  const {profile,akcs} = pins;
  const {account:issuer}=profile;
  const access:KeyRequest = {...akcs,issuer,purpose:'ES256_ISSUE_SHA256'};
  // Ring 0 spec 466 L34. The key service's access token and the key's public
  // half do not depend on what is signed, so they are asked for while the
  // evidence is judged. Neither can sign: the key signs only under evidence.
  // One token serves the two calls of one signature, and is judged at each.
  async function open() {
    let held:Awaited<ReturnType<NameServices['DELEGATION']['workload']>>|undefined;
    const good=(grant:NonNullable<typeof held>)=>{
      const at=now();
      return grant.issuer===issuer && grant.purpose===access.purpose &&
        grant.baseUrl===akcs.baseUrl && grant.tenantId===akcs.tenantId && grant.keyId===akcs.keyId &&
        typeof grant.token==='string' && grant.token.length>0 && Number.isSafeInteger(grant.expiresAt) &&
        grant.expiresAt>at && grant.expiresAt<=at+60_000;
    };
    const signer = await createAkcsEs256Signer({
      baseUrl:akcs.baseUrl,tenantId:akcs.tenantId,
      tokenProvider:async()=>{
        if(!held||!good(held)||held.expiresAt<=now()+5_000)held=await env.DELEGATION.workload({...access});
        ensure(good(held));
        return held.token;
      },
      fetch:(url,init)=>env.AKCS.fetch(new Request(url,init)),
    },{keyId:akcs.keyId,signingPurpose:access.purpose});
    const point=signer.publicJwk();
    ensure(point.x===profile.publicKeyJwk.x && point.y===profile.publicKeyJwk.y);
    return signer;
  }
  let opening:ReturnType<typeof open>|undefined;
  return {
    issuanceEvidence(r,claims) {
      opening=open();
      opening.catch(()=>undefined); // judged when it signs
      return env.DELEGATION.issuanceEvidence(r,claims);
    },
    async signCredential(account,keyId,message,release) {
      ensure(account===issuer && keyId===profile.keyId);
      const ready=opening??open();
      opening=undefined;
      return (await ready).sign(message,release);
    },
  };
}

/** The coordinates arrive as JSON. Heights and the epoch are decimal strings. */
function coordinates(value:unknown):Registration {
  const r=value as Record<string,unknown>, o=r?.origin as Record<string,unknown>;
  ensure(r && typeof r==='object' && o && typeof o==='object' &&
    Object.keys(r).sort().join(' ')==='blockHash blockNumber chainId epoch logIndex name origin owner registry transactionHash' &&
    Object.keys(o).sort().join(' ')==='bridge credits message originBlockHash originBlockNumber originChainId originTx paidLogIndex' &&
    typeof r.name==='string' && r.name.length<=67 && [r.owner,r.registry,o.credits,o.bridge].every(address) &&
    [r.blockHash,r.transactionHash,o.originTx,o.originBlockHash,o.message].every(hash) &&
    [r.epoch,r.blockNumber,o.originBlockNumber].every(count) && [r.chainId,r.logIndex,o.originChainId,o.paidLogIndex].every(index));
  return {name:r.name as string,registry:r.registry as Hex,chainId:r.chainId as number,owner:r.owner as Hex,
    epoch:BigInt(r.epoch as string),blockNumber:BigInt(r.blockNumber as string),blockHash:r.blockHash as Hex,
    transactionHash:r.transactionHash as Hex,logIndex:r.logIndex as number,
    origin:{originChainId:o.originChainId as number,credits:o.credits as Hex,bridge:o.bridge as Hex,originTx:o.originTx as Hex,
      originBlockNumber:BigInt(o.originBlockNumber as string),originBlockHash:o.originBlockHash as Hex,
      paidLogIndex:o.paidLogIndex as number,message:o.message as Hex}};
}

async function body(request:Request,limit:number) {
  ensure(request.method==='POST' && request.body && request.headers.get('content-type')==='application/json');
  const reader=request.body.getReader();
  const decoder=new TextDecoder('utf-8',{fatal:true});
  let data='',size=0;
  for(;;){
    const part=await reader.read();
    if(part.done)break;
    size+=part.value.length;
    if(size>limit){await reader.cancel();throw Error('issuer_unavailable');}
    data+=decoder.decode(part.value,{stream:true});
  }
  return JSON.parse(data+decoder.decode()) as Record<string,unknown>;
}

export function nameWorker(env:NameServices, now:()=>number=Date.now, release?:NameRelease) {
  const pins=operatorPins(env);
  const {profile}=pins;
  const member=memberPins(env,profile)?.profile;
  // Never share a holder proof between concurrent or retried requests.
  const forRequest=()=>{
    let redeemed='';
    let holder:{action:NameAction;request:NameRequest}|{action:MemberAction;request:MemberRequest}|undefined;
    let clear:(()=>void)|undefined;
    const began=now();
    // Stage names and elapsed time for the operator's live tail. No request data.
    const trace=(stage:string)=>console.log(JSON.stringify({issuer:'name',stage,ms:now()-began}));
    const named=(action:Action):NameAction=>{
      ensure(action.purpose==='name.register' && (action.operation==='registered'||action.operation==='offer') &&
        typeof action.reference==='string');
      return {operation:action.operation,purpose:action.purpose,issuer:action.issuer,reference:action.reference};
    };
    // Spec 465 §4. No caller names a membership's operation. Before the proof
    // is redeemed the reference is absent and the authority requires the id
    // it recomputes. Afterwards it is the id of the request that was redeemed.
    const membership=(action:Action):MemberAction=>{
      const {operation,purpose,issuer,reference}=action;
      ensure(member && purpose==='estate.member' && (operation==='member'||operation==='offer'));
      if(operation==='offer'){
        ensure(typeof reference==='string');
        return {operation,purpose,issuer,reference};
      }
      ensure(reference===undefined);
      const known=holder?.action.purpose==='estate.member'?holder.request.operationId:undefined;
      return {operation,purpose,issuer,...(known?{reference:known}:{})};
    };
    const store=env.ISSUER_VAULT;
    const vault:IssuerVault={
      read:key=>store.read(key),status:key=>store.status(key),enroll:(...args)=>store.enroll(...args),
      async reserve(key,r) {
        // The vault asks back, through the release, whether this exact
        // reservation still has a live holder proof. Open it for this request only.
        // A reservation of one type is opened only by a proof of that type, under that type's profile.
        ensure(holder&&!clear&&(r.type==='NameRegistered'
          ? holder.action.purpose==='name.register'&&holder.action.operation==='registered'
          : r.type==='EstateMember'&&!!member&&holder.action.purpose==='estate.member'&&holder.action.operation==='member'));
        try{clear=release?.enter(r,{...holder,proof:redeemed,profile:r.type==='EstateMember'?member!:profile});}
        catch(e){trace('release_enter_refused');throw e;}
        try{return await store.reserve(key,r);}
        catch(e){trace('vault_reserve_refused');throw e;}
      },
    };
    const api=createNameIssuerBinding<string>({
      now,trace,profiles:{NameRegistered:profile,...(member?{EstateMember:member}:{})},
      // One issuer, one vault: both types allocate from the same status lists.
      vaults:{NameRegistered:vault,...(member?{EstateMember:vault}:{})},
      custody:custodyFor(env,pins,now),
      settled:operationId=>env.AUTHORITY.settled(operationId),
      core:{
        credentialDigestOf, issueVcJwt, parseIssuerDidWeb, bitstringStatusEntries,
        checkIssuanceProfile:(...args)=>env.TRUST.checkIssuanceProfile(...args),
        resolveProtectedRole:(...args)=>env.TRUST.resolveProtectedRole(...args),
        verifyNameRegistration:(...args)=>env.REGISTRATIONS.verifyNameRegistration(...args),
        createCredentialStatusHistory:origin=>env.ISSUER_VAULT.createCredentialStatusHistory(origin),
      },
      async authorize(proof,action) {
        ensure(typeof proof==='string' && proof.length>0 && proof.length<=16_384 && !/\s/.test(proof));
        if(action.purpose==='estate.member'){
          const asked=membership(action);
          const answer=await env.AUTHORITY.redeem(proof,asked);
          if (!answer) return null;
          ensure(Object.keys(answer).sort().join(' ')===memberBinding);
          const request=answer as MemberRequest;
          redeemed=proof;
          holder={action:asked.operation==='member'?{...asked,reference:request.operationId}:asked,request};
          return request;
        }
        const wanted=named(action);
        const answer=await env.AUTHORITY.redeem(proof,wanted);
        if (!answer) return null;
        ensure(Object.keys(answer).sort().join(' ')==='audience estate holder name operationId origin quoteDigest request subject validUntil');
        const request=answer as NameRequest;
        redeemed=proof;
        holder={action:wanted,request};
        return request;
      },
      async current(request,action,p) {
        if(!('operationId' in request) || !redeemed)return false;
        if(action.purpose==='estate.member')
          return !('quoteDigest' in request) && env.AUTHORITY.current(request,membership(action),p,redeemed);
        return 'quoteDigest' in request && env.AUTHORITY.current(request,named(action),p,redeemed);
      },
    });
    return {async fetch(request:Request){
      try{return await api.fetch(request);}finally{clear?.();}
    }};
  };
  const refused=(status=403)=>Response.json({state:'refused'},{status,headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});
  return {async fetch(request:Request){
    // Private binding only. Prepare the public endorsement while the estate signs.
    if (request.url==='https://issuers.internal/prepare-name') {
      const audience=request.headers.get('x-ap-audience');
      if(request.method==='POST' && !request.body && audience && /^0x[0-9a-f]{40}$/.test(audience)) {
        try {
          await env.TRUST.resolveProtectedRole('NameRegistered',issuerQuery('NameRegistered',profile,audience,Math.floor(now()/1000)));
        } catch { /* The authenticated operation runs its own full checks. */ }
      }
      return new Response(null,{status:204,headers:{'cache-control':'no-store'}});
    }
    // The same for the member type, when this station carries it.
    if (request.url==='https://issuers.internal/prepare-member') {
      const audience=request.headers.get('x-ap-audience');
      if(member && request.method==='POST' && !request.body && audience && /^0x[0-9a-f]{40}$/.test(audience)) {
        try {
          await env.TRUST.resolveProtectedRole('EstateMember',issuerQuery('EstateMember',member,audience,Math.floor(now()/1000)));
        } catch { /* The authenticated operation runs its own full checks. */ }
      }
      return new Response(null,{status:204,headers:{'cache-control':'no-store'}});
    }
    // Private binding only. Where a name the subject owns was registered: public
    // chain coordinates and nothing else. Every later step checks them again.
    if (request.url==='https://issuers.internal/locate-name') {
      try {
        const input=await body(request,512);
        const subject=/^eip155:([1-9]\d{0,15}):(0x[0-9a-f]{40})$/.exec(typeof input.subject==='string'?input.subject:'');
        ensure(Object.keys(input).sort().join(' ')===(input.standBy===true?'name standBy subject':'name subject') && subject && typeof input.name==='string' &&
          /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.me$/.test(input.name));
        // A name just paid for is issued within seconds of being found. The vault's key service token takes a third of
        // a second and depends on nothing here, so it is asked for now (Ring 0 spec 466 L52). It lives under a minute.
        if(input.standBy===true)void (async()=>env.ISSUER_VAULT.ready?.())().catch(()=>undefined);
        const found=await env.REGISTRATIONS.locateName(input.name,{chainId:Number(subject[1]),account:subject[2] as Hex},...(input.standBy===true?[true] as const:[] as const));
        const headers={'cache-control':'no-store','x-content-type-options':'nosniff'};
        if(!found?.origin) return Response.json({state:'unknown'},{status:404,headers});
        const {origin:act,...commons}=found;
        return Response.json({state:'located',registration:{...commons,epoch:commons.epoch.toString(),blockNumber:commons.blockNumber.toString(),
          origin:{...act,originBlockNumber:act.originBlockNumber.toString()}}},{headers});
      } catch { return refused(); }
    }
    if (request.url==='https://issuers.internal/enrol-name') {
      try {
        const input=await body(request,20_000);
        ensure(Object.keys(input).sort().join(' ')==='proof registration' && typeof input.proof==='string' &&
          /^[^\s]{1,16384}$/.test(input.proof));
        const result=await env.AUTHORITY.enrol(input.proof,coordinates(input.registration));
        return Response.json(result,{status:result.state==='enrolled'?200:403,
          headers:{'cache-control':'no-store','x-content-type-options':'nosniff'}});
      } catch { return refused(); }
    }
    return forRequest().fetch(request);
  }};
}
