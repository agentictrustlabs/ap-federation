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
  type NameIssuerConfig, type NameRequest, type Action, type Hex, type IssuerProfile,
  type IssuerVault, type IssuerCore, type Registration,
} from '@ap-federation/federated-email';
import type {NameAction} from './name-authority.js';
import type {NameRelease} from './name-release.js';

type Custody = NameIssuerConfig<string>['custody'];
type Akcs = {baseUrl:string;tenantId:string;keyId:string};
type KeyRequest = Akcs & {issuer:string;purpose:'ES256_ISSUE_SHA256'};
type SlotOrigin = Parameters<IssuerCore['createCredentialStatusHistory']>[0];
export interface NamePins { profile:IssuerProfile; akcs:Akcs }

/** Each interface is a private service binding. */
export interface NameServices {
  NAME_ISSUER:string;
  AUTHORITY:{
    enrol(proof:string,registration:Registration):Promise<{state:'enrolled';operationId:Hex}|{state:'refused'}>;
    settled(operationId:Hex):Promise<{operationId:Hex;quoteDigest:Hex;subject:string;registration:Registration}|null>;
    redeem(proof:string,action:NameAction):Promise<NameRequest|null>;
    current(request:NameRequest,action:NameAction,profile:IssuerProfile,proof:string):Promise<boolean>;
    confirmedUntil(request:NameRequest,action:NameAction,profile:IssuerProfile,proof:string):Promise<number>;
  };
  /** Reads both chains at blocks their consensus proved final (name-registration.ts). */
  REGISTRATIONS:Pick<IssuerCore,'verifyNameRegistration'> & {
    locateName(name:string,subject:{chainId:number;account:Hex}):Promise<Registration|null>;
  };
  TRUST:Pick<IssuerCore,'resolveProtectedRole'|'checkIssuanceProfile'>;
  ISSUER_VAULT:IssuerVault & {createCredentialStatusHistory(origin:SlotOrigin):Promise<object>};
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

function custodyFor(env:NameServices,pins:NamePins,now:()=>number):Custody {
  const {profile,akcs} = pins;
  const access:KeyRequest = {...akcs,issuer:profile.account,purpose:'ES256_ISSUE_SHA256'};
  return {
    issuanceEvidence:(r,claims)=>env.DELEGATION.issuanceEvidence(r,claims),
    async signCredential(issuer,keyId,message,release) {
      ensure(issuer===profile.account && keyId===profile.keyId);
      const signer = await createAkcsEs256Signer({
        baseUrl:akcs.baseUrl,tenantId:akcs.tenantId,
        tokenProvider:async()=>{
          const grant=await env.DELEGATION.workload({...access});
          const at=now();
          ensure(grant.issuer===issuer && grant.purpose===access.purpose &&
            grant.baseUrl===akcs.baseUrl && grant.tenantId===akcs.tenantId && grant.keyId===akcs.keyId &&
            typeof grant.token==='string' && grant.token.length>0 && Number.isSafeInteger(grant.expiresAt) &&
            grant.expiresAt>at && grant.expiresAt<=at+60_000);
          return grant.token;
        },
        fetch:(url,init)=>env.AKCS.fetch(new Request(url,init)),
      },{keyId:akcs.keyId,signingPurpose:access.purpose});
      const point=signer.publicJwk();
      ensure(point.x===profile.publicKeyJwk.x && point.y===profile.publicKeyJwk.y);
      return signer.sign(message,release);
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
  // Never share a holder proof between concurrent or retried requests.
  const forRequest=()=>{
    let redeemed='';
    let holder:{action:NameAction;request:NameRequest}|undefined;
    let clear:(()=>void)|undefined;
    const began=now();
    // Stage names and elapsed time for the operator's live tail. No request data.
    const trace=(stage:string)=>console.log(JSON.stringify({issuer:'name',stage,ms:now()-began}));
    const named=(action:Action):NameAction=>{
      ensure(action.purpose==='name.register' && (action.operation==='registered'||action.operation==='offer') &&
        typeof action.reference==='string');
      return {operation:action.operation,purpose:action.purpose,issuer:action.issuer,reference:action.reference};
    };
    const store=env.ISSUER_VAULT;
    const vault:IssuerVault={
      read:key=>store.read(key),status:key=>store.status(key),enroll:(...args)=>store.enroll(...args),
      async reserve(key,r) {
        // The vault asks back, through the release, whether this exact
        // reservation still has a live holder proof. Open it for this request only.
        ensure(holder&&holder.action.operation==='registered'&&!clear);
        try{clear=release?.enter(r,{...holder,proof:redeemed,profile});}
        catch(e){trace('release_enter_refused');throw e;}
        try{return await store.reserve(key,r);}
        catch(e){trace('vault_reserve_refused');throw e;}
      },
    };
    const api=createNameIssuerBinding<string>({
      now,trace,profiles:{NameRegistered:profile},vaults:{NameRegistered:vault},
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
        const wanted=named(action);
        const request=await env.AUTHORITY.redeem(proof,wanted);
        if (!request) return null;
        ensure(Object.keys(request).sort().join(' ')==='audience estate holder name operationId origin quoteDigest request subject validUntil');
        redeemed=proof;
        holder={action:wanted,request};
        return request;
      },
      async current(request,action,p) {
        if(!('operationId' in request) || !redeemed)return false;
        return env.AUTHORITY.current(request,named(action),p,redeemed);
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
    // Private binding only. Where a name the subject owns was registered: public
    // chain coordinates and nothing else. Every later step checks them again.
    if (request.url==='https://issuers.internal/locate-name') {
      try {
        const input=await body(request,512);
        const subject=/^eip155:([1-9]\d{0,15}):(0x[0-9a-f]{40})$/.exec(typeof input.subject==='string'?input.subject:'');
        ensure(Object.keys(input).sort().join(' ')==='name subject' && subject && typeof input.name==='string' &&
          /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.me$/.test(input.name));
        const found=await env.REGISTRATIONS.locateName(input.name,{chainId:Number(subject[1]),account:subject[2] as Hex});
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
