// Spec 464 §5 N2. Disposable local ceremony: enrol, registered, offer, verified. The
// authority is the real one over SQLite; chain readers, trust and custody are
// narrow doubles.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {SignJWT,exportJWK,generateKeyPair,decodeJwt} from 'jose';
import {afterEach,expect,it} from 'vitest';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {memberOperation,nameEnrolment,type Hex,type IssuerProfile,type IssuerTransaction,type MemberRequest,type Registration,type Reservation,type TemporarySql} from '@ap-federation/federated-email';
import {memberRequestDigest,type MemberAttestation,type MemberHolderRequest} from '../src/member-authority.js';
import {createNameAuthority,type NameAction,type NameHolderRequest,type NameOperation} from '../src/name-authority.js';
import {nameWorker,type NamePins,type NameServices} from '../src/name-worker.js';
import {verifyOwner} from '../src/name-registration.js';
import {nameVaultOperator} from '../src/name-vault.js';
import {testCustodian} from './test-custodian.js';
import {loadCore as load} from './checked-core.js';
import {dataKeys} from './vault-custody.js';
import {createPrivateVault,ledgerBinding,nameInventory,type VaultPins} from '../src/issuer-vault.js';
import {NameRelease} from '../src/name-release.js';
import {recoverAddress} from 'viem';
import {generatePrivateKey,privateKeyToAccount} from 'viem/accounts';
import {changeHash,changeTypedData,type StatusCommand} from '../src/status-change.js';
import type {Head} from '../src/issuer-ledger.js';

const databases:DatabaseSync[]=[];
afterEach(()=>{for(const d of databases.splice(0)) d.close();});
const word=(c:string,n=64):Hex=>('0x'+c.repeat(n)) as Hex;
const id=()=>crypto.randomUUID();
const at=Date.now();

async function setup(withMember=false) {
  const db=new DatabaseSync(':memory:');
  databases.push(db);
  const storage:TemporarySql={
    sql:{exec:(query,...args)=>{const rows=db.prepare(query).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}
      catch(e){db.exec('ROLLBACK');throw e;}},
  };
  const testHsm=testCustodian();
  const did='did:web:names.example.invalid:a:'+word('a',40);
  const pins:NamePins={
    akcs:{baseUrl:'https://keys.example.invalid',tenantId:'names',keyId:'issuance'},
    profile:{
      account:'eip155:41:'+word('a',40),did,typeId:'https://catalog.example.invalid/NameRegistered',
      context:{name:'https://catalog.example.invalid/name'},keyId:'issuer-key:vc-jose:names-1',
      publicKeyJwk:testHsm.jwk,pins:{definitionDigest:word('b'),policyDigest:word('c')},frameworkDigest:word('d'),
      rootDigest:word('e'),lifetimeSeconds:86400,revocationList:'https://names.example.invalid/status/revocation',
      suspensionList:'https://names.example.invalid/status/suspension',tokenList:'token',
    },
  };
  const holderKey=await generateKeyPair('ES256');
  const scope={subject:'eip155:44:'+word('3',40),estate:'first',origin:'https://first.example.invalid',audience:word('8',40)};
  const authorityPins={estate:scope.estate,origin:scope.origin,audience:scope.audience,issuer:pins.profile.account,chainId:44,
    kid:'name-holder:first-v1',publicKeyJwk:await exportJWK(holderKey.publicKey),profileDigest:digest(pins.profile)};
  const registration:Registration={name:'sample.me',registry:word('4',40),chainId:41,owner:word('3',40),epoch:0n,blockNumber:9n,
    blockHash:word('5'),transactionHash:word('6'),logIndex:5,origin:{originChainId:44,credits:word('7',40),bridge:word('9',40),
      originTx:word('1'),originBlockNumber:3n,originBlockHash:word('2'),paidLogIndex:2,message:word('f')}};
  const ids=nameEnrolment(digest,registration);
  const link={holder:id(),request:id(),...ids,name:registration.name};
  const state={now:at,consent:true,grant:true,bound:true,signatures:0,releaseDigest:'',published:'valid' as 'valid'|'revoked',chainReads:0};
  async function proof(operation:NameOperation,reference:string=ids.operationId) {
    const action:NameAction={operation,issuer:word('a',40),purpose:'name.register',reference};
    const intent={scope,operation:'proof',operationId:link.operationId,action};
    const req:NameHolderRequest={binding:{...scope,...link,validUntil:state.now+3600000},action,nonce:id(),expiresAt:state.now+30000,
      authorization:{intentDigest:digest(intent),decision:'match',consentDigest:digest({consent:true}),
        delegationDigest:digest({custody:1}),validUntil:state.now+30000}};
    return new SignJWT({request:req,iss:scope.origin,aud:pins.profile.account,sub:scope.subject,jti:req.nonce,
      iat:Math.floor(state.now/1000),exp:Math.ceil(req.expiresAt/1000),
    }).setProtectedHeader({alg:'ES256',kid:authorityPins.kid,typ:'ap-name-holder+jwt'}).sign(holderKey.privateKey);
  }
  // Spec 465 §4. The same issuer's second type: its own definition, grant and lifetime.
  const memberProfile:IssuerProfile={...pins.profile,typeId:'https://catalog.example.invalid/EstateMember',
    context:{estate:'https://catalog.example.invalid/estate',origin:'https://catalog.example.invalid/origin'},
    pins:{definitionDigest:word('1'),policyDigest:word('2')},rootDigest:word('3'),lifetimeSeconds:30*86400};
  const memberGrant=word('4');
  const authority=createNameAuthority(authorityPins,
    {async inspect(r){return state.consent?{proofDigest:digest(r),validUntil:r.expiresAt}:null;}},storage,()=>state.now,
    withMember?{profileDigest:digest(memberProfile)}:undefined);
  const row=new Map<string,object>();
  const vault=nameVaultOperator(pins.profile,{
    async transaction(fn) {
      const data=structuredClone(row);
      const tx:IssuerTransaction={
        async read(key){return data.get(key)??null;},
        async create(key,item){if(data.has(key)) throw Error('conflict');data.set(key,item);},
        async allocated(){return false;},
      };
      const result=await fn(tx);
      data.forEach((v,k)=>row.set(k,v));
      return result;
    },
    async status(){return state.published;},
  },async origin=>({...origin,events:[]}),withMember?memberProfile:undefined);
  const env:NameServices={
    NAME_ISSUER:JSON.stringify(pins),
    ...(withMember?{MEMBER_ISSUER:JSON.stringify({profile:memberProfile})}:{}),
    AUTHORITY:authority,
    REGISTRATIONS:{async verifyNameRegistration(reg,subject){
      state.chainReads++;
      return state.bound&&subject.account===reg.owner ? {ok:true,node:word('6'),owner:reg.owner,epoch:reg.epoch,binding:word('5'),
        finalizedBlockHash:word('7'),finalizedBlockNumber:12n} : {ok:false};
    },async locateName(name,subject,standBy){
      if(standBy!==undefined&&standBy!==true)return null;
      return name===registration.name&&subject.account===registration.owner&&subject.chainId===registration.origin!.originChainId?registration:null;
    }},
    TRUST:{
      async checkIssuanceProfile(){return {decision:'match'};},
      async resolveProtectedRole(type,q) {
        if (withMember && type==='EstateMember') {
          if (q.purpose!=='estate.member' || q.assurance!=='estate-attested-membership' || q.rootDigest!==memberProfile.rootDigest ||
              q.definitionDigest!==memberProfile.pins.definitionDigest || q.selectors.join(' ')!=='estate origin' ||
              q.subject!==pins.profile.account || q.audience!==scope.audience || !state.grant) return {decision:'deny'};
          return {decision:'match',leafDigest:memberGrant,checkedAt:q.now,freshUntil:q.now+30,
            path:[{subject:'root',role:'accreditor'},{subject:q.subject,role:'issuer'}]};
        }
        if (type!=='NameRegistered' || q.purpose!=='name.register' || q.assurance!=='finalized-registry-ownership' ||
            q.subject!==pins.profile.account || q.audience!==scope.audience || !state.grant) return {decision:'deny'};
        return {decision:'match',leafDigest:word('f'),checkedAt:q.now,freshUntil:q.now+30,
          path:[{subject:'root',role:'accreditor'},{subject:q.subject,role:'issuer'}]};
      },
    },
    ISSUER_VAULT:vault,
    DELEGATION:{
      async workload(access){return {...access,token:'synthetic',expiresAt:state.now+30_000};},
      async issuanceEvidence(r,claims) {
        expect(r.type).toBe('NameRegistered');
        expect(r.observation.binding).toBe('origin-act-v1');
        state.releaseDigest=claims.digest;
        return {audience:'names',evidenceToken:'one-release'};
      },
    },
    AKCS:{async fetch(request){
      expect(request.headers.get('x-akcs-tenant-id')).toBe('names');
      const base={protectionLevel:'CVM_WRAPPED',publicKeyJwk:{...testHsm.jwk,kid:'issued-key'}};
      if(new URL(request.url).pathname==='/v1/keys/issuance/public-key') return Response.json(base);
      const body=await request.text();
      expect(request.headers.get('x-akcs-body-sha256')).toBe(createHash('sha256').update(body).digest('base64url'));
      const data=JSON.parse(body);
      expect(data).toEqual({digest:state.releaseDigest,signingPurpose:'ES256_ISSUE_SHA256',
        authority:{audience:'names',evidenceToken:'one-release'}});
      state.signatures++;
      return Response.json({...base,signatureEncoding:'RS_64',
        signature:'0x'+Buffer.from(testHsm.signReleasedDigest(data.digest)).toString('hex')});
    }},
  };
  const wire=(r:Registration)=>JSON.parse(JSON.stringify(r,(_,v)=>typeof v==='bigint'?v.toString():v));
  // The private vault the deployment runs: encrypted ledger, its own trust
  // read, its own read of the chain, and the approval the custody broker asks for.
  const release=new NameRelease();
  let custody:ReturnType<typeof dataKeys>|undefined;
  // What the private vault is told by its two holder reads. A test replaces one to lie to it.
  const live={sequence:1,count:1,inventoryDigest:word('9')},asked:Head[]=[];
  // The issuer account's one custodian, as the trust Worker would read it. No other signature is accepted.
  const custodian=privateKeyToAccount(generatePrivateKey());
  const told={
    async approves(c:StatusCommand,signature:Hex) {
      const who=await recoverAddress({hash:changeHash(c),signature}).catch(()=>null);
      return who===custodian.address?{hash:changeHash(c),freshUntil:Math.floor(state.now/1000)+30}:null;
    },
    relay:(ref:Parameters<NameRelease['current']>[0])=>release.current(ref,authority,()=>state.now),
    attested:(ref:{requestDigest:string;operationId:string}):Promise<MemberAttestation|null>=>authority.attested(ref),
  };
  async function privateVault(memberPins:VaultPins['member']|false=withMember&&{profile:memberProfile,grantDigest:memberGrant},
      patch:Partial<VaultPins>={},primaryNames?:VaultPins) {
    const vc=await load('verifiable-credentials'),envelopes=await load('vault');
    // One key service per deployment: a vault opened again finds the keys of its own records.
    const {keyId,provider}=custody??=dataKeys(pins.profile.account,at,'names');
    const vaultPins:VaultPins={station:'names',profile:pins.profile,audience:scope.audience,grantDigest:word('f'),keyId,
      ...(memberPins?{member:memberPins}:{}),...patch};
    const open=()=>createPrivateVault(vaultPins,
      storage,{...vc,...envelopes},provider,{
        ...(primaryNames?{primaryNames}:{}),
        TRUST:{...env.TRUST,approvesStatusChange:(...a)=>told.approves(...a)},REGISTRATIONS:env.REGISTRATIONS,
        ...(memberPins?{AUTHORITY:{attested:ref=>told.attested(ref)}}:{}),
        CONFIRMED:{current:ref=>told.relay(ref)},
        PUBLISHED:{async current(head){asked.push(head);return {...head,freshUntilMs:state.now+10_000};},
          async held(){return {issuer:pins.profile.account,...live,freshUntilMs:state.now+10_000};}},
      },()=>state.now);
    env.ISSUER_VAULT=open().vault;
    return open;
  }
  async function post(path:string,input:object) {
    const res=await nameWorker(env,()=>state.now,release).fetch(new Request('https://issuers.internal/'+path,{method:'POST',
      headers:{'content-type':'application/json'},body:JSON.stringify(input)}));
    expect(res.headers.get('cache-control')).toBe('no-store');
    return {status:res.status,body:await res.json() as Record<string,string>};
  }
  const operationId=memberOperation(digest,scope);
  async function memberProof(operation:'member'|'offer'='member',reference:string=operationId,patch:Partial<MemberRequest>={}) {
    const binding:MemberRequest={...scope,holder:link.holder,request:operationId,operationId,validUntil:state.now+3600000,...patch};
    const action={operation,issuer:word('a',40),purpose:'estate.member' as const,reference};
    const intent={scope:{subject:binding.subject,estate:binding.estate,origin:binding.origin,audience:binding.audience},
      operation:'proof',operationId:binding.operationId,action};
    const req:MemberHolderRequest={binding,action,nonce:id(),expiresAt:state.now+30000,
      authorization:{intentDigest:digest(intent),decision:'match',consentDigest:digest({consent:true}),
        delegationDigest:digest({custody:1}),validUntil:state.now+30000}};
    return new SignJWT({request:req,iss:scope.origin,aud:pins.profile.account,sub:binding.subject,jti:req.nonce,
      iat:Math.floor(state.now/1000),exp:Math.ceil(req.expiresAt/1000),
    }).setProtectedHeader({alg:'ES256',kid:authorityPins.kid,typ:'ap-name-holder+jwt'}).sign(holderKey.privateKey);
  }
  // The custody broker's part for a member reservation. The naming one is the double above, unchanged.
  const seen={reservations:[] as string[],approvals:[] as unknown[],fail:false,approve:undefined as undefined|((d:string)=>Promise<unknown>)};
  const names=env.DELEGATION.issuanceEvidence;
  env.DELEGATION.issuanceEvidence=async(r,claims)=>{
    if(r.type!=='EstateMember') return names(r,claims);
    expect(r.observation.binding).toBe('estate-attestation-v1');
    seen.reservations.push(digest(r));
    if(seen.approve) seen.approvals.push(await seen.approve(digest(r)));
    if(seen.fail) throw Error('custody offline');
    state.releaseDigest=claims.digest;
    return {audience:'names',evidenceToken:'one-release'};
  };
  return {post,proof,state,registration,ids,wire,pins,scope,env,privateVault,testHsm,memberProof,memberProfile,memberGrant,operationId,
    seen,told,link,storage,db,live,asked,custodian,keys:()=>custody!};
}

it('enrols an owned name, issues one credential and delivers it to its holder',async()=>{
  const f=await setup();
  // Nothing is issued for an operation nobody enrolled.
  expect((await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body.state).toBe('pending');
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)})).body)
    .toEqual({state:'enrolled',operationId:f.ids.operationId});
  const recorded=await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId});
  expect(recorded.body.state).toBe('recorded');
  // A repeat returns the same offer and signs nothing new.
  expect((await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body).toEqual(recorded.body);
  expect(f.state.signatures).toBe(1);
  const offer=await f.post('offer',{proof:await f.proof('offer',recorded.body.offerRef),offerRef:recorded.body.offerRef!});
  expect(offer.body.type).toBe('NameRegistered');
  const vc=decodeJwt(offer.body.credential!) as Record<string,any>;
  expect(vc.credentialSubject).toEqual({name:'sample.me',epoch:0});
  expect(vc.issuer).toBe(f.pins.profile.did);
  expect(vc.holder).toBe(f.scope.subject);
});

it('refuses when a link is missing and serves no mailbox route',async()=>{
  const f=await setup();
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:{...f.wire(f.registration),logIndex:6}})).status).toBe(403);
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:{...f.wire(f.registration),extra:1}})).status).toBe(403);
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)})).status).toBe(200);
  const registered=async()=>(await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body.state;
  f.state.bound=false;                       // the chain does not show the binding
  expect(await registered()).toBe('refused');
  f.state.bound=true; f.state.grant=false;   // the issuer's accreditation is withdrawn
  expect(await registered()).toBe('refused');
  f.state.grant=true; f.state.consent=false; // the estate no longer stands behind the proof
  expect(await registered()).toBe('refused');
  f.state.consent=true;
  const used=await f.proof('registered');
  expect((await f.post('registered',{proof:used,operationId:f.ids.operationId})).body.state).toBe('recorded');
  expect((await f.post('registered',{proof:used,operationId:f.ids.operationId})).body.state).toBe('refused');
  expect(f.state.signatures).toBe(1);
  for (const path of ['send','confirm','resume','receipt'])
    expect((await f.post(path,{proof:await f.proof('registered')})).status).toBe(403);
});

it('issues through the private vault only while the holder release is live and the chain shows the binding',async()=>{
  const f=await setup(),open=await f.privateVault();
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)})).status).toBe(200);
  const registered=async()=>(await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body;
  // The vault reads the chain itself. When its read disagrees with the issuer's, nothing is reserved or signed.
  const reader=f.env.REGISTRATIONS.verifyNameRegistration;
  let calls=0;
  f.env.REGISTRATIONS.verifyNameRegistration=async(...args)=>++calls===2?{ok:false}:reader(...args);
  expect((await registered()).state).toBe('pending');
  expect(f.state.signatures).toBe(0);
  f.env.REGISTRATIONS.verifyNameRegistration=reader;
  // The custody broker's question is answered only inside the request that holds the proof.
  const evidence=f.env.DELEGATION.issuanceEvidence;
  let approved:unknown,reservation='';
  f.env.DELEGATION.issuanceEvidence=async(r,claims)=>{
    reservation=digest(r);
    approved=await open().current(reservation);
    return evidence(r,claims);
  };
  const recorded=await registered();
  expect(recorded.state).toBe('recorded');
  expect(approved).toMatchObject({reservationDigest:reservation,subject:f.scope.subject});
  expect((approved as {binding:object}).binding).toMatchObject({estate:f.scope.estate,origin:f.scope.origin,audience:f.scope.audience});
  expect(await open().current(reservation)).toBeNull();
  expect(f.state.signatures).toBe(1);
  const offer=await f.post('offer',{proof:await f.proof('offer',recorded.offerRef),offerRef:recorded.offerRef!});
  expect((decodeJwt(offer.body.credential!) as Record<string,any>).credentialSubject).toEqual({name:'sample.me',epoch:0});
  // A repeat finds the sealed record and signs nothing.
  expect(await registered()).toEqual(recorded);
  expect(f.state.signatures).toBe(1);
});

// Ring 0 spec 466 L51. Keys are asked for beside the checks. The checks still decide.
it('has both data keys of a write asked for before the holder is answered for, and writes nothing when the holder is refused',async()=>{
  const f=await setup();await f.privateVault();
  await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)});
  const registered=async()=>(await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body.state;
  const rows=()=>Number((f.db.prepare('SELECT COUNT(*) AS n FROM batches').get() as {n:number}).n);
  const {relay}=f.told,ready:number[]=[];
  let refuse=true;
  f.told.relay=async ref=>{
    const before=f.keys().calls();
    await new Promise(r=>setTimeout(r,20));
    ready.push(f.keys().calls()-before);
    return refuse?null:relay(ref);
  };
  expect(await registered()).toBe('pending');
  expect(ready).toEqual([2]);
  expect(rows()).toBe(0);
  expect(f.state.signatures).toBe(0);
  refuse=false;
  expect(await registered()).toBe('recorded');
  expect(rows()).toBe(2); // the reservation and its credential
  expect(ready).toEqual([2,2,2]);
  // A repeat has nothing to write, so no key is made for it.
  expect(await registered()).toBe('recorded');
  expect(rows()).toBe(2);
  expect(ready).toEqual([2,2,2,0]);
});

// Ring 0 spec 466 L52.
it('gets the vault its key service token while a name just paid for is looked for, and never depends on it',async()=>{
  const f=await setup(),open=await f.privateVault();
  f.keys().state.tokenUntil=f.state.now+30_000;
  let asked=0;
  f.env.ISSUER_VAULT={...open().vault,ready:async()=>{asked++;await open().ready();}};
  const subject=f.scope.subject,name=f.registration.name;
  expect((await f.post('locate-name',{name,subject})).status).toBe(200);
  expect(asked).toBe(0); // only a name that is about to be issued
  expect((await f.post('locate-name',{name,subject,standBy:true})).status).toBe(200);
  await new Promise(r=>setTimeout(r,5));
  expect([asked,f.keys().mints(),f.keys().calls()]).toEqual([1,1,0]); // a token, and no key
  await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)});
  const registered=async()=>(await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body.state;
  expect(await registered()).toBe('recorded');
  expect(f.keys().mints()).toBe(2); // the same one for every new key, and one to open records
  for(const ready of [async()=>{throw Error('offline');},()=>new Promise<void>(()=>{}),undefined]) {
    f.env.ISSUER_VAULT={...open().vault,...(ready?{ready}:{})};
    expect((await f.post('locate-name',{name,subject,standBy:true})).status).toBe(200);
  }
});

it('yields a credential a stranger verifies: issuer key, both signed status lists and the current owner',async()=>{
  const f=await setup();
  await f.privateVault();
  const vc=await load('verifiable-credentials');
  await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)});
  const recorded=(await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body;
  const {credential}=(await f.post('offer',{proof:await f.proof('offer',recorded.offerRef),offerRef:recorded.offerRef!})).body;
  const p=f.pins.profile;
  const facet={subjectAgent:p.account.split(':')[2],keyId:p.keyId,suite:'es256-vc-jose',publicKeyJwk:p.publicKeyJwk,credentialTypes:[p.typeId]};
  const entries=(decodeJwt(credential!) as {credentialStatus:{statusPurpose:string;statusListIndex:string;statusListCredential:string}[]}).credentialStatus;
  expect(entries.map(e=>e.statusListCredential).sort()).toEqual([p.revocationList,p.suspensionList].sort());
  const lists={fetched:[] as string[],set:'' as ''|'revocation'|'suspension'};
  // The publisher's part: one list per purpose, signed by the same facet key.
  async function fetchStatusList(url:string) {
    lists.fetched.push(url);
    const purpose=url===p.revocationList?'revocation':'suspension';
    const bits=vc.createStatusBitstring();
    const entry=entries.find(e=>e.statusPurpose===purpose)!;
    if(lists.set===purpose) vc.setStatusBit(bits,Number(entry.statusListIndex),true);
    const second=Math.floor(f.state.now/1000)*1000;
    return vc.issueVcJwt(vc.buildStatusListCredential({issuerDid:p.did,listId:url,purpose,
      validFrom:new Date(second-1000).toISOString(),validUntil:new Date(second+60_000).toISOString(),
      encodedList:await vc.encodeStatusList(bits)}),{facet,signer:{alg:'ES256',sign:async(bytes:Uint8Array)=>f.testHsm.signList(bytes)}});
  }
  const readers={expectedIssuerDid:p.did,nowMs:f.state.now,fetchStatusList,
    async resolveFacet(keyId:string,{issuerDid}:{issuerDid:string}) {
      return keyId===p.keyId&&issuerDid===p.did?{ok:true,facet}:{ok:false,reason:'issuer_key_unresolved'};
    }};
  const result=await vc.verifyVcJwt(credential,readers);
  expect(result.valid,result.reason).toBe(true);
  expect(result.statusChecked).toBe(true);
  expect(lists.fetched.sort()).toEqual([p.revocationList,p.suspensionList].sort());
  expect(result.credential.holder).toBe(f.scope.subject);
  expect(result.credential.credentialSubject).toEqual({name:'sample.me',epoch:0});
  // The relying side then asks the chain who owns the name now (spec 464 §4).
  const pointers={async settled(id:string){return id===f.ids.operationId?{subject:f.scope.subject,registration:f.registration}:null;}};
  const owner=()=>verifyOwner(pointers,f.env.REGISTRATIONS.verifyNameRegistration,{subject:f.scope.subject,name:'sample.me',
    operationId:f.ids.operationId,epoch:0,nowSeconds:Math.floor(f.state.now/1000)},()=>f.state.now);
  expect(await owner()).toBe(true);
  f.state.bound=false;
  expect(await owner()).toBe(false);
  // Suspended or revoked on the signed list, the same credential no longer verifies.
  for(const purpose of ['suspension','revocation'] as const) {
    lists.set=purpose;
    const refused=await vc.verifyVcJwt(credential,readers);
    expect(refused.valid).toBe(false);
    expect(refused.status).toBe(purpose==='suspension'?'suspended':'revoked');
  }
  // Another issuer's key, or a list signed by another key, proves nothing.
  lists.set='';
  expect((await vc.verifyVcJwt(credential,{...readers,expectedIssuerDid:p.did.replace(/a{40}$/,'b'.repeat(40))})).valid).toBe(false);
  const other=testCustodian();
  expect((await vc.verifyVcJwt(credential,{...readers,fetchStatusList:async(url:string)=>{
    const purpose=url===p.revocationList?'revocation':'suspension';
    return vc.issueVcJwt(vc.buildStatusListCredential({issuerDid:p.did,listId:url,purpose,
      validFrom:new Date(f.state.now-1000).toISOString(),validUntil:new Date(f.state.now+60_000).toISOString(),
      encodedList:await vc.encodeStatusList(vc.createStatusBitstring())}),{facet,signer:{alg:'ES256',sign:async(b:Uint8Array)=>other.signList(b)}});
  }})).valid).toBe(false);
});

it('answers where an owned name was registered in the form the enrolment accepts, and nothing else',async()=>{
  const f=await setup();
  const subject='eip155:'+f.registration.origin!.originChainId+':'+f.registration.owner;
  const found=await f.post('locate-name',{name:f.registration.name,subject});
  expect(found.status).toBe(200);
  expect(found.body).toEqual({state:'located',registration:f.wire(f.registration)});
  // The answer goes straight into the enrolment.
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:(found.body as unknown as {registration:object}).registration})).status).toBe(200);
  expect((await f.post('locate-name',{name:f.registration.name,subject,standBy:true})).body).toEqual(found.body);
  for(const standBy of [false,1,'true'])expect((await f.post('locate-name',{name:f.registration.name,subject,standBy})).status).toBe(403);
  expect((await f.post('locate-name',{name:'another-name.me',subject})).status).toBe(404);
  expect((await f.post('locate-name',{name:f.registration.name,subject:'eip155:1:0x'+'9'.repeat(40)})).status).toBe(404);
  for(const bad of [{name:f.registration.name},{name:'Bad.me',subject},{name:f.registration.name,subject:f.registration.owner},
    {name:f.registration.name,subject,extra:1}]) expect((await f.post('locate-name',bad)).status).toBe(403);
});

// Spec 465 §4. The member credential: a second type of the naming issuer.
it('issues a member credential beside a name, from the estate attestation, through the private vault',async()=>{
  const f=await setup(true),open=await f.privateVault();
  f.seen.approve=d=>open().current(d);
  const recorded=await f.post('member',{proof:await f.memberProof()});
  expect(recorded.body.state).toBe('recorded');
  expect(recorded.body.offerRef![0]).toBe('b');
  // The vault's approval for the custody broker comes from the authority's own record of the proof.
  expect(f.seen.approvals[0]).toMatchObject({reservationDigest:f.seen.reservations[0],subject:f.scope.subject,grantDigest:f.memberGrant,
    binding:{request:f.operationId,holder:f.link.holder,estate:f.scope.estate,origin:f.scope.origin,audience:f.scope.audience}});
  expect(await open().current(f.seen.reservations[0]!)).toBeNull();
  // A repeat returns the same offer and signs nothing new.
  expect((await f.post('member',{proof:await f.memberProof()})).body).toEqual(recorded.body);
  expect(f.state.signatures).toBe(1);
  const offer=await f.post('offer',{proof:await f.memberProof('offer',recorded.body.offerRef),offerRef:recorded.body.offerRef!});
  expect(offer.body.type).toBe('EstateMember');
  const credential=offer.body.credential!;
  const document=decodeJwt(credential) as Record<string,any>;
  expect(document.credentialSubject).toEqual({id:f.scope.subject,estate:f.scope.estate,origin:f.scope.origin});
  expect(document.type).toEqual(['VerifiableCredential',f.memberProfile.typeId]);
  expect(document.issuer).toBe(f.pins.profile.did);
  expect(document.holder).toBe(f.scope.subject);
  expect(document.credentialProfile).toEqual(f.memberProfile.pins);
  expect(Date.parse(document.validUntil)-Date.parse(document.validFrom)).toBe(30*86400_000);
  // A stranger verifies it with the naming issuer's key and the naming issuer's two lists.
  const vc=await load('verifiable-credentials'),p=f.memberProfile;
  const facet={subjectAgent:p.account.split(':')[2],keyId:p.keyId,suite:'es256-vc-jose',publicKeyJwk:p.publicKeyJwk,
    credentialTypes:[f.pins.profile.typeId,p.typeId]};
  const second=Math.floor(f.state.now/1000)*1000;
  const result=await vc.verifyVcJwt(credential,{expectedIssuerDid:p.did,nowMs:f.state.now,
    async fetchStatusList(url:string) {
      const purpose=url===p.revocationList?'revocation':'suspension';
      return vc.issueVcJwt(vc.buildStatusListCredential({issuerDid:p.did,listId:url,purpose,
        validFrom:new Date(second-1000).toISOString(),validUntil:new Date(second+60_000).toISOString(),
        encodedList:await vc.encodeStatusList(vc.createStatusBitstring())}),{facet,signer:{alg:'ES256',sign:async(bytes:Uint8Array)=>f.testHsm.signList(bytes)}});
    },
    async resolveFacet(keyId:string,{issuerDid}:{issuerDid:string}) {
      return keyId===p.keyId&&issuerDid===p.did?{ok:true,facet}:{ok:false,reason:'issuer_key_unresolved'};
    }});
  expect(result.valid,result.reason).toBe(true);
  expect(result.statusChecked).toBe(true);
  // The same station and the same vault still issue the name, with its own handle, grant and subject.
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)})).status).toBe(200);
  const name=await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId});
  expect(name.body.state).toBe('recorded');
  expect(name.body.offerRef![0]).toBe('a');
  const named=await f.post('offer',{proof:await f.proof('offer',name.body.offerRef),offerRef:name.body.offerRef!});
  expect(named.body.type).toBe('NameRegistered');
  expect((decodeJwt(named.body.credential!) as Record<string,any>).credentialSubject).toEqual({name:'sample.me',epoch:0});
  expect((await f.post('offer',{proof:await f.memberProof('offer',recorded.body.offerRef),offerRef:recorded.body.offerRef!})).body.type).toBe('EstateMember');
  expect(f.state.signatures).toBe(2);
});

it('seals the same member reservation under a later proof after a failed attempt',async()=>{
  const f=await setup(true);
  await f.privateVault();
  // The reservation is made and the signing fails. Nothing is sealed.
  f.seen.fail=true;
  expect((await f.post('member',{proof:await f.memberProof()})).body.state).toBe('pending');
  expect(f.state.signatures).toBe(0);
  // Twenty minutes later: a new proof, with a new nonce and a new validity, from the same holder.
  f.seen.fail=false;
  f.state.now+=1_200_000;
  const recorded=await f.post('member',{proof:await f.memberProof()});
  expect(recorded.body.state).toBe('recorded');
  expect(f.seen.reservations).toHaveLength(2);
  expect(f.seen.reservations[1]).toBe(f.seen.reservations[0]);
  expect(f.state.signatures).toBe(1);
  // The offer is read later still, and a retry after that signs nothing.
  f.state.now+=1_200_000;
  const offer=await f.post('offer',{proof:await f.memberProof('offer',recorded.body.offerRef),offerRef:recorded.body.offerRef!});
  expect(offer.body.type).toBe('EstateMember');
  expect((await f.post('member',{proof:await f.memberProof()})).body).toEqual(recorded.body);
  expect(f.state.signatures).toBe(1);
});

it('refuses a member proof for another estate, origin, audience, subject or operation, and keeps the two types apart',async()=>{
  const f=await setup(true);
  await f.privateVault();
  const member=async(patch:Partial<MemberRequest>,reference?:string)=>
    (await f.post('member',{proof:await f.memberProof('member',reference,patch)})).body.state;
  const other=(scope:{subject?:string;estate?:string;origin?:string})=>{
    const next=memberOperation(digest,{...f.scope,...scope});
    return [{...scope,operationId:next,request:next},next] as const;
  };
  const [estate,estateId]=other({estate:'second'});
  const [origin,originId]=other({origin:'https://second.example.invalid'});
  const [chain,chainId]=other({subject:'eip155:45:'+word('3',40)});
  expect(await member(estate,estateId)).toBe('refused');
  expect(await member(origin,originId)).toBe('refused');
  expect(await member(chain,chainId)).toBe('refused');
  expect(await member({audience:word('9',40)})).toBe('refused');
  expect(await member({estate:'second'})).toBe('refused');
  // An id that is not the recomputed one, whoever signed it.
  expect(await member({operationId:word('c'),request:word('c')},word('c'))).toBe('refused');
  expect(await member({},word('c'))).toBe('refused');
  // A name proof never obtains a member credential, and a member proof never obtains a name.
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)})).status).toBe(200);
  expect((await f.post('member',{proof:await f.proof('registered')})).body.state).toBe('refused');
  expect((await f.post('registered',{proof:await f.memberProof(),operationId:f.ids.operationId})).body.state).toBe('refused');
  expect((await f.post('registered',{proof:await f.memberProof(),operationId:f.operationId})).body.state).toBe('refused');
  expect((await f.post('enrol-name',{proof:await f.memberProof(),registration:f.wire(f.registration)})).status).toBe(403);
  // The caller names no operation.
  expect((await f.post('member',{proof:await f.memberProof(),operationId:f.operationId})).status).toBe(403);
  expect(f.state.signatures).toBe(0);
  expect(f.seen.reservations).toHaveLength(0);
  const issued=await f.post('member',{proof:await f.memberProof()});
  expect(issued.body.state).toBe('recorded');
  // The estate withdraws, or the issuer's member grant ends: nothing more is read or signed.
  const ref=issued.body.offerRef!;
  f.state.consent=false;
  expect((await f.post('offer',{proof:await f.memberProof('offer',ref),offerRef:ref})).status).toBe(403);
  f.state.consent=true; f.state.grant=false;
  expect((await f.post('offer',{proof:await f.memberProof('offer',ref),offerRef:ref})).status).toBe(403);
  f.state.grant=true;
  // A handle is read only as its own type, and only with a proof of that type.
  expect((await f.post('offer',{proof:await f.proof('offer',ref),offerRef:ref})).status).toBe(403);
  expect((await f.post('offer',{proof:await f.memberProof('offer','a'+ref.slice(1)),offerRef:'a'+ref.slice(1)})).status).toBe(403);
  expect((await f.post('offer',{proof:await f.memberProof('offer',ref),offerRef:ref})).status).toBe(200);
  expect(f.state.signatures).toBe(1);
});

it('has no member type on a station without the member profile, and refuses a profile that is not the issuer\'s own',async()=>{
  const f=await setup();
  expect((await f.post('member',{proof:await f.memberProof()})).body.state).toBe('refused');
  expect(f.state.signatures).toBe(0);
  const g=await setup(true);
  const broken=(patch:object)=>nameWorker({...g.env,MEMBER_ISSUER:JSON.stringify({profile:{...g.memberProfile,...patch}})},()=>g.state.now);
  for(const patch of [{account:'eip155:41:'+word('b',40)},{keyId:'issuer-key:vc-jose:other'},{tokenList:'other'},{lifetimeSeconds:86400},
    {rootDigest:g.pins.profile.rootDigest},{pins:g.pins.profile.pins},{typeId:g.pins.profile.typeId},{did:g.pins.profile.did+'0'},{extra:1}])
    expect(()=>broken(patch)).toThrow();
  expect(()=>nameWorker({...g.env,MEMBER_ISSUER:JSON.stringify({profile:g.memberProfile,akcs:g.pins.akcs})},()=>g.state.now)).toThrow();
});

it('lets the vault decide a member from the authority\'s own record and never from the issuing Worker\'s relay',async()=>{
  const f=await setup(true);
  await f.privateVault();
  const issue=async()=>(await f.post('member',{proof:await f.memberProof()})).body.state;
  const {relay,attested}=f.told;
  const stranger='eip155:44:'+word('5',40);
  // The relay names another subject, or another request: the record does not agree and nothing is reserved.
  f.told.relay=async ref=>{const r=await relay(ref);return r&&{...r,subject:stranger};};
  expect(await issue()).toBe('pending');
  f.told.relay=async ref=>{const r=await relay(ref);return r&&{...r,binding:{...r.binding,holder:id()}};};
  expect(await issue()).toBe('pending');
  f.told.relay=relay;
  // The authority holds no record, or its record is of another subject, estate, origin, audience or holder.
  f.told.attested=async()=>null;
  expect(await issue()).toBe('pending');
  for(const lie of [(r:MemberAttestation)=>({...r,subject:stranger}),
    (r:MemberAttestation)=>({...r,binding:{...r.binding,estate:'second'}}),
    (r:MemberAttestation)=>({...r,binding:{...r.binding,origin:'https://second.example.invalid'}}),
    (r:MemberAttestation)=>({...r,binding:{...r.binding,audience:word('9',40)}}),
    (r:MemberAttestation)=>({...r,binding:{...r.binding,holder:id()}}),
    (r:MemberAttestation)=>({...r,binding:{...r.binding,request:word('c')}}),
    (r:MemberAttestation)=>({...r,freshUntil:f.state.now}),
    (r:MemberAttestation)=>({...r,validUntil:f.state.now})]) {
    f.told.attested=async ref=>{const r=await attested(ref);return r&&lie(r);};
    expect(await issue()).toBe('pending');
  }
  // A relay that agrees with a lying record still fails: the reservation's digest commits to the request.
  f.told.attested=async ref=>{const r=await attested(ref);return r&&{...r,subject:stranger};};
  f.told.relay=async ref=>{const r=await relay(ref);return r&&{...r,subject:stranger};};
  expect(await issue()).toBe('pending');
  expect(f.state.signatures).toBe(0);
  expect(f.seen.reservations).toHaveLength(0);
  expect(Number((f.db.prepare('SELECT COUNT(*) AS n FROM batches').get() as {n:number}).n)).toBe(0);
  f.told.attested=attested; f.told.relay=relay;
  expect(await issue()).toBe('recorded');
  expect(f.state.signatures).toBe(1);
});

it('opens the existing ledger unchanged when the member pins are added, and refuses a changed naming pin',async()=>{
  // The naming vault as it is deployed today: no member type.
  const f=await setup(true);
  const before=await f.privateVault(false);
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)})).status).toBe(200);
  const name=await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId});
  expect(name.body.state).toBe('recorded');
  // Without the member pins the vault reserves no member.
  expect((await f.post('member',{proof:await f.memberProof()})).body.state).toBe('pending');
  const rows=()=>Number((f.db.prepare('SELECT COUNT(*) AS n FROM batches').get() as {n:number}).n);
  const written=rows();
  expect(written).toBeGreaterThan(0);
  const key=digest({issuer:f.pins.profile.account,type:'NameRegistered',operation:f.ids.operationId}) as Hex;
  const held=await before().vault.read(key);
  expect(held?.sealed).toBeTruthy();
  // The same storage, now with the member pins: the same ledger, the same record, and a new type beside it.
  const after=await f.privateVault({profile:f.memberProfile,grantDigest:f.memberGrant});
  expect(await after().vault.read(key)).toEqual(held);
  expect(rows()).toBe(written);
  expect((await f.post('offer',{proof:await f.proof('offer',name.body.offerRef),offerRef:name.body.offerRef!})).body.type).toBe('NameRegistered');
  expect((await f.post('member',{proof:await f.memberProof()})).body.state).toBe('recorded');
  expect(rows()).toBeGreaterThan(written);
  // Member pins that change later are still the same ledger. A changed naming pin is not.
  const changed=await f.privateVault({profile:{...f.memberProfile,rootDigest:word('6')},grantDigest:word('7')});
  expect(await changed().vault.read(key)).toEqual(held);
  const other=await f.privateVault({profile:f.memberProfile,grantDigest:f.memberGrant},{grantDigest:word('8')});
  await expect(other().vault.read(key)).rejects.toThrow();
  const plain=await f.privateVault(false);
  expect(await plain().vault.read(key)).toEqual(held);
});

it('computes the ledger binding over the pins that existed before the member type',()=>{
  const profile={account:'eip155:41:'+word('a',40),did:'did:web:names.example.invalid:a:'+word('a',40)} as IssuerProfile;
  const pins:VaultPins={station:'names',profile,audience:word('8',40),grantDigest:word('f'),keyId:id()};
  const member={profile:{...profile,typeId:'m'} as IssuerProfile,grantDigest:word('4')};
  // Exactly the digest the deployed vault computed before this change.
  expect(ledgerBinding(pins)).toBe(digest(pins));
  expect(ledgerBinding({...pins,member})).toBe(digest(pins));
  expect(ledgerBinding({...pins,member:{...member,grantDigest:word('5')}})).toBe(digest(pins));
  const mail:VaultPins={profile,audience:word('8',40),grantDigest:word('f'),keyId:id(),
    receipt:{did:profile.did,kid:profile.did+'#connection',publicKeyJwk:{kty:'EC'}}};
  expect(ledgerBinding(mail)).toBe(digest(mail));
  // Every other pin is in it.
  for(const patch of [{grantDigest:word('e')},{audience:word('9',40)},{keyId:id()},{station:undefined},{profile:{...profile,did:profile.did+'0'}}])
    expect(ledgerBinding({...pins,...patch} as VaultPins)).not.toBe(digest(pins));
});

// ── a change to a credential that was issued (external review, 2026-12-27) ──
async function issued() {
  const f=await setup(true),open=await f.privateVault();
  await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)});
  const name=(await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body;
  const member=(await f.post('member',{proof:await f.memberProof()})).body;
  const offers={
    NameRegistered:async()=>f.post('offer',{proof:await f.proof('offer',name.offerRef),offerRef:name.offerRef!}),
    EstateMember:async()=>f.post('offer',{proof:await f.memberProof('offer',member.offerRef),offerRef:member.offerRef!}),
  };
  const credentials={NameRegistered:(await offers.NameRegistered()).body.credential!,EstateMember:(await offers.EstateMember()).body.credential!};
  let n=0;
  const command=(type:keyof typeof offers,action:StatusCommand['action'],expectedRevision:number,patch:Partial<StatusCommand>={}):StatusCommand=>({
    issuer:f.pins.profile.account,actor:f.pins.profile.account,credentialDigest:digest(decodeJwt(credentials[type])) as Hex,
    policyDigest:(type==='EstateMember'?f.memberProfile:f.pins.profile).pins.policyDigest as Hex,
    mandateDigest:type==='EstateMember'?f.memberGrant:word('f'),evidenceDigest:word('1'),reasonRef:word('2'),
    operationId:digest({operation:++n}) as Hex,action,expectedRevision,at:Math.floor(f.state.now/1000),...patch});
  const sign=(c:StatusCommand,by=f.custodian)=>by.signTypedData(changeTypedData(c));
  const change=async(c:StatusCommand)=>open().change(c,await sign(c));
  const head=async()=>(await open().source.projection()).head;
  // The publisher's part: the signed lists for the inventory the vault projects now.
  let slots:{list:string;index:number;status:string}[]=[];
  const publish=async()=>{const p=await open().source.projection();slots=p.slots;Object.assign(f.live,{sequence:p.head.sequence,count:p.head.count,inventoryDigest:p.head.inventoryDigest});};
  await publish();
  // A stranger: the credential, the issuer's key and the two published lists. Nothing from the vault.
  const vc=await load('verifiable-credentials');
  const stranger=async(type:keyof typeof offers)=>{
    const p=f.pins.profile,second=Math.floor(f.state.now/1000)*1000;
    const facet={subjectAgent:p.account.split(':')[2],keyId:p.keyId,suite:'es256-vc-jose',publicKeyJwk:p.publicKeyJwk,
      credentialTypes:[p.typeId,f.memberProfile.typeId]};
    const r=await vc.verifyVcJwt(credentials[type],{expectedIssuerDid:p.did,nowMs:f.state.now,
      async fetchStatusList(url:string) {
        const purpose=url===p.revocationList?'revocation':'suspension',bits=vc.createStatusBitstring();
        for(const s of slots)if(s.list===p.keyId&&s.status===(purpose==='revocation'?'revoked':'suspended'))vc.setStatusBit(bits,s.index,true);
        return vc.issueVcJwt(vc.buildStatusListCredential({issuerDid:p.did,listId:url,purpose,
          validFrom:new Date(second-1000).toISOString(),validUntil:new Date(second+60_000).toISOString(),
          encodedList:await vc.encodeStatusList(bits)}),{facet,signer:{alg:'ES256',sign:async(b:Uint8Array)=>f.testHsm.signList(b)}});
      },
      async resolveFacet(){return {ok:true,facet};}});
    return r.valid?'valid':r.status??r.reason;
  };
  return {...f,open,offers,command,sign,change,head,publish,stranger};
}

it.each(['NameRegistered','EstateMember'] as const)('suspends, reinstates and revokes an issued %s, and a stranger reads each from the published lists',async type=>{
  const f=await issued(),other=type==='EstateMember'?'NameRegistered':'EstateMember';
  const sealed=()=>f.db.prepare('SELECT revision,sealed FROM batches ORDER BY revision').all();
  const before=sealed(),start=(await f.head()).sequence;
  expect(await f.stranger(type)).toBe('valid');
  const suspend=f.command(type,'suspend',0);
  expect(await f.change(suspend)).toEqual({state:'recorded',sequence:start+1,revision:1,status:'suspended'});
  expect(f.asked.at(-1)).toMatchObject({sequence:start+1});
  // Recorded, not yet published: the issuer stops offering it at once. The stranger still reads the last lists.
  expect((await f.offers[type]()).status).toBe(403);
  expect(await f.stranger(type)).toBe('valid');
  await f.publish();
  expect(await f.stranger(type)).toBe('suspended');
  expect(await f.stranger(other)).toBe('valid');
  expect((await f.offers[other]()).status).toBe(200);
  // Reinstated: not offered again until lists that say so are live.
  expect(await f.change(f.command(type,'reinstate',1))).toMatchObject({state:'recorded',sequence:start+2,revision:2,status:'valid'});
  expect((await f.offers[type]()).status).toBe(403);
  await f.publish();
  expect((await f.offers[type]()).status).toBe(200);
  expect(await f.stranger(type)).toBe('valid');
  // Revoked is the end of it.
  expect(await f.change(f.command(type,'revoke',2))).toMatchObject({state:'recorded',status:'revoked'});
  await f.publish();
  expect(await f.stranger(type)).toBe('revoked');
  for(const action of ['reinstate','suspend','revoke'] as const)
    expect(await f.change(f.command(type,action,3))).toEqual({state:'refused',reason:'revoked'});
  expect((await f.head()).sequence).toBe(start+3);
  expect((await f.offers[type]()).status).toBe(403);
  // What was issued is untouched: three records were added and none was rewritten.
  expect(sealed().slice(0,before.length)).toEqual(before);
  expect(sealed()).toHaveLength(before.length+3);
  // Asking for it again does not issue another.
  expect(f.state.signatures).toBe(2);
});

it('takes a status change only from the issuer\'s own account, for its own credential, policy and mandate',async()=>{
  const f=await issued(),start=(await f.head()).sequence;
  const c=f.command('NameRegistered','revoke',0),somebody=privateKeyToAccount(generatePrivateKey());
  const refused=async(command:unknown,signature:Hex)=>{
    const r=await f.open().change(command,signature);
    expect(r.state).toBe('refused');
    return r.state==='refused'?r.reason:'';
  };
  expect(await refused(c,await f.sign(c,somebody))).toBe('not_signed_by_issuer');
  expect(await refused(c,'0x')).toBe('not_signed_by_issuer');
  // A signature answers for one exact command.
  for(const patch of [{action:'suspend' as const},{expectedRevision:1},{operationId:word('9')},{at:c.at-1},{reasonRef:word('8')}])
    expect(await refused({...c,...patch},await f.sign(c))).toBe('not_signed_by_issuer');
  const signed=async(patch:Partial<StatusCommand>)=>{const x={...c,...patch};return refused(x,await f.sign(x));};
  const elsewhere='eip155:41:'+word('b',40);
  expect(await signed({issuer:elsewhere,actor:elsewhere})).toBe('other_issuer');
  expect(await signed({mandateDigest:f.memberGrant})).toBe('other_mandate');
  expect(await signed({policyDigest:word('8')})).toBe('other_mandate');
  // The other type's policy with its own mandate, for this credential.
  expect(await signed({policyDigest:f.memberProfile.pins.policyDigest as Hex,mandateDigest:f.memberGrant})).toBe('binding_mismatch');
  expect(await signed({credentialDigest:word('7')})).toBe('unknown_credential');
  expect(await signed({expectedRevision:1})).toBe('revision_conflict');
  expect(await signed({action:'reinstate'})).toBe('invalid_transition');
  expect(await refused({...c,actor:elsewhere},await f.sign(c))).toBe('invalid_command');
  expect(await refused({...c,extra:1},await f.sign(c))).toBe('invalid_command');
  expect((await f.head()).sequence).toBe(start);
  // A vault whose trust Worker cannot judge a change makes none.
  f.told.approves=async()=>null;
  expect(await refused(c,await f.sign(c))).toBe('not_signed_by_issuer');
});

it('records a change once: a repeat finds it, starts its publication again, and the same id cannot carry another',async()=>{
  const f=await issued(),c=f.command('EstateMember','suspend',0);
  const signature=await f.sign(c);
  const first=await f.open().change(c,signature);
  expect(first).toMatchObject({state:'recorded',revision:1});
  // The process stopped between the write and the publication. The signature is old by the time it is asked again.
  f.asked.length=0;f.state.now+=3_600_000;f.told.approves=async()=>null;
  expect(await f.open().change(c,signature)).toEqual({...first,state:'duplicate'});
  expect(f.asked).toHaveLength(1);
  expect(await f.open().change({...c,action:'revoke'},signature)).toEqual({state:'refused',reason:'operation_conflict'});
  expect(await f.open().change({...f.command('NameRegistered','revoke',0),operationId:c.operationId},signature)).toEqual({state:'refused',reason:'operation_conflict'});
});

it('a stopped publication is started again by the next question about the credential',async()=>{
  const f=await issued();
  await f.change(f.command('NameRegistered','suspend',0));await f.publish();
  await f.change(f.command('NameRegistered','reinstate',1));
  f.asked.length=0;
  expect((await f.offers.NameRegistered()).status).toBe(403);
  expect(f.asked.at(-1)).toMatchObject({sequence:(await f.head()).sequence});
});

it('a failed write leaves nothing, and a change and an issuance that race both land',async()=>{
  const f=await issued(),start=(await f.head()).sequence,c=f.command('NameRegistered','revoke',0);
  f.db.exec("CREATE TRIGGER fail_commit BEFORE INSERT ON inventory BEGIN SELECT RAISE(ABORT,'offline');END;");
  await expect(f.change(c)).rejects.toThrow('offline');
  f.db.exec('DROP TRIGGER fail_commit');
  expect((await f.head()).sequence).toBe(start);
  // Two changes and one other write at the same moment. Each reads again when another landed first.
  const d=f.command('EstateMember','suspend',0);
  const replies=await Promise.all([f.change(c),f.change(d)]);
  expect(replies.map(r=>r.state)).toEqual(['recorded','recorded']);
  expect((await f.head()).sequence).toBe(start+2);
  // Two different changes signed for the same revision: one lands, the other is refused and changes nothing.
  const pair=await Promise.all([f.change(f.command('EstateMember','reinstate',1)),f.change(f.command('EstateMember','revoke',1))]);
  expect(pair.filter(r=>r.state==='recorded')).toHaveLength(1);
  expect(pair.find(r=>r.state==='refused')).toMatchObject({reason:expect.stringMatching(/^(revoked|revision_conflict)$/)});
});

it('a name issued while another credential is being revoked keeps both writes',async()=>{
  const f=await setup(true),open=await f.privateVault();
  const member=(await f.post('member',{proof:await f.memberProof()})).body;
  const credential=(await f.post('offer',{proof:await f.memberProof('offer',member.offerRef),offerRef:member.offerRef!})).body.credential!;
  await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)});
  const c:StatusCommand={issuer:f.pins.profile.account,actor:f.pins.profile.account,credentialDigest:digest(decodeJwt(credential)) as Hex,
    policyDigest:f.memberProfile.pins.policyDigest as Hex,mandateDigest:f.memberGrant,evidenceDigest:word('1'),reasonRef:word('2'),
    operationId:word('5'),action:'revoke',expectedRevision:0,at:Math.floor(f.state.now/1000)};
  // The revocation lands inside the issuance, after its reservation and before its seal.
  const evidence=f.env.DELEGATION.issuanceEvidence;
  let reply:unknown;
  f.env.DELEGATION.issuanceEvidence=async(r,claims)=>{reply=await open().change(c,await f.custodian.signTypedData(changeTypedData(c)));return evidence(r,claims);};
  const name=await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId});
  expect(reply).toMatchObject({state:'recorded',status:'revoked'});
  expect(name.body.state).toBe('recorded');
  const p=await open().source.projection();
  expect(p.slots.map(s=>s.status).sort()).toEqual(['revoked','revoked','valid','valid']);
});

it('shares status allocation only for a distinct grant of the same naming issuer',()=>{
  const profile={account:'eip155:41:'+word('a',40),did:'did:web:names.example.invalid:a:'+word('a',40),
    rootDigest:word('5'),frameworkDigest:word('7'),tokenList:'https://names.example.invalid/token'} as IssuerProfile;
  const a:VaultPins={station:'names',profile,audience:word('8',40),grantDigest:word('f'),keyId:id()};
  const b:VaultPins={...a,audience:word('9',40),grantDigest:word('e'),profile:{...profile,rootDigest:word('3'),frameworkDigest:word('4')}};
  expect(nameInventory(a,b)).toEqual(ledgerBinding(a));
  for(const patch of [{keyId:id()},{audience:a.audience},{grantDigest:a.grantDigest},{profile},
    {profile:{...b.profile,tokenList:'https://other.invalid/token'}},{member:{profile,grantDigest:word('2')}}])
    expect(()=>nameInventory(a,{...b,...patch})).toThrow();
});

it('keeps a sealed name private when a second Home confirms the same registration',async()=>{
  const f=await setup(true),first=await f.privateVault();
  expect((await f.post('enrol-name',{proof:await f.proof('enrol'),registration:f.wire(f.registration)})).status).toBe(200);
  expect((await f.post('registered',{proof:await f.proof('registered'),operationId:f.ids.operationId})).body.state).toBe('recorded');
  const primary:VaultPins={station:'names',profile:f.pins.profile,audience:f.scope.audience,grantDigest:word('f'),
    member:{profile:f.memberProfile,grantDigest:f.memberGrant},keyId:f.keys().keyId};
  const audience=word('9',40),grantDigest=word('8');
  const profile={...primary.profile,rootDigest:word('7'),frameworkDigest:word('6')};
  const second=await f.privateVault(false,{profile,audience,grantDigest},primary);
  const key=digest({issuer:profile.account,type:'NameRegistered',operation:f.ids.operationId});
  const held=await first().vault.read(key);
  expect(held?.sealed).toBeTruthy();
  const {slots,...r}=held!.reservation;
  const d=digest(held!.reservation);
  await expect(second().vault.read(key)).rejects.toThrow('issuer_vault_unavailable');
  await expect(second().vault.enroll(key,d,held!.sealed!)).rejects.toThrow('issuer_vault_unavailable');
  expect(await second().current(d)).toBeNull();
  // A valid release in the second Home must not reveal the first Home's existing entry on retry.
  const binding={request:id(),holder:id(),estate:'second',origin:'https://second.example.invalid',audience};
  const subject=f.scope.subject;
  f.told.relay=async()=>({subject,binding,validUntil:f.state.now+3600000,freshUntil:f.state.now+30000});
  const reads=f.state.chainReads;
  const proposal={...r,profileDigest:digest(profile),grant:{...r.grant,leafDigest:grantDigest},
    requestDigest:digest({subject,...binding,...f.ids,name:f.registration.name})};
  await expect(second().vault.reserve(key,proposal)).rejects.toThrow('issuer_vault_unavailable');
  expect(f.state.chainReads).toBe(reads+1);
  // A different registration gets its own slots in the same inventory.
  const reg={...f.registration,name:'second.me',transactionHash:word('b')};
  const ids=nameEnrolment(digest,reg);
  const other=digest({issuer:profile.account,type:'NameRegistered',operation:ids.operationId});
  const {verification,...facts}=r.observation;
  const observed={...facts,name:reg.name,transactionHash:reg.transactionHash,...ids};
  const pending=await second().vault.reserve(other,{...proposal,operationId:ids.operationId,
    requestDigest:digest({subject,...binding,...ids,name:reg.name}),observation:{...observed,verification},
    evidenceDigest:digest(observed)});
  expect(pending.reservation.slots.bitstring).not.toBe(slots.bitstring);
  expect(pending.reservation.slots.token).not.toBe(slots.token);
  expect(await second().vault.read(other)).toEqual(pending);
  await expect(first().vault.read(other)).rejects.toThrow('issuer_vault_unavailable');
  expect(await first().vault.read(key)).toEqual(held);
});
