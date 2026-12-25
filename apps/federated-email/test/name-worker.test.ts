// Spec 464 §5 N2. Disposable local ceremony: enrol, registered, offer, verified. The
// authority is the real one over SQLite; chain readers, trust and custody are
// narrow doubles.
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {SignJWT,exportJWK,generateKeyPair,decodeJwt} from 'jose';
import {afterEach,expect,it} from 'vitest';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {nameEnrolment,type Hex,type IssuerTransaction,type Registration,type TemporarySql} from '@ap-federation/federated-email';
import {createNameAuthority,type NameAction,type NameHolderRequest,type NameOperation} from '../src/name-authority.js';
import {nameWorker,type NamePins,type NameServices} from '../src/name-worker.js';
import {verifyOwner} from '../src/name-registration.js';
import {nameVaultOperator} from '../src/name-vault.js';
import {testCustodian} from './test-custodian.js';
import {loadCore as load} from './checked-core.js';
import {dataKeys} from './vault-custody.js';
import {createPrivateVault} from '../src/issuer-vault.js';
import {NameRelease} from '../src/name-release.js';

const databases:DatabaseSync[]=[];
afterEach(()=>{for(const d of databases.splice(0)) d.close();});
const word=(c:string,n=64):Hex=>('0x'+c.repeat(n)) as Hex;
const id=()=>crypto.randomUUID();
const at=Date.now();

async function setup() {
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
  const authority=createNameAuthority(authorityPins,
    {async inspect(r){return state.consent?{proofDigest:digest(r),validUntil:r.expiresAt}:null;}},storage,()=>state.now);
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
  },async origin=>({...origin,events:[]}));
  const env:NameServices={
    NAME_ISSUER:JSON.stringify(pins),
    AUTHORITY:authority,
    REGISTRATIONS:{async verifyNameRegistration(reg,subject){
      state.chainReads++;
      return state.bound&&subject.account===reg.owner ? {ok:true,node:word('6'),owner:reg.owner,epoch:reg.epoch,binding:word('5'),
        finalizedBlockHash:word('7'),finalizedBlockNumber:12n} : {ok:false};
    },async locateName(name,subject){
      return name===registration.name&&subject.account===registration.owner&&subject.chainId===registration.origin!.originChainId?registration:null;
    }},
    TRUST:{
      async checkIssuanceProfile(){return {decision:'match'};},
      async resolveProtectedRole(type,q) {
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
  async function privateVault() {
    const vc=await load('verifiable-credentials'),envelopes=await load('vault');
    const {keyId,provider}=dataKeys(pins.profile.account,at,'names');
    const open=()=>createPrivateVault({station:'names',profile:pins.profile,audience:scope.audience,grantDigest:word('f'),keyId},
      storage,{...vc,...envelopes},provider,{
        TRUST:env.TRUST,REGISTRATIONS:env.REGISTRATIONS,
        CONFIRMED:{current:ref=>release.current(ref,authority,()=>state.now)},
        PUBLISHED:{async current(head){return {...head,freshUntilMs:state.now+10_000};},
          async held(){return {issuer:pins.profile.account,sequence:1,count:1,inventoryDigest:word('9'),freshUntilMs:state.now+10_000};}},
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
  return {post,proof,state,registration,ids,wire,pins,scope,env,privateVault,testHsm};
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
  expect((await f.post('locate-name',{name:'another-name.me',subject})).status).toBe(404);
  expect((await f.post('locate-name',{name:f.registration.name,subject:'eip155:1:0x'+'9'.repeat(40)})).status).toBe(404);
  for(const bad of [{name:f.registration.name},{name:'Bad.me',subject},{name:f.registration.name,subject:f.registration.owner},
    {name:f.registration.name,subject,extra:1}]) expect((await f.post('locate-name',bad)).status).toBe(403);
});
