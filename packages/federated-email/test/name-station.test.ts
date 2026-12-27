// Spec 464 §§3–4. A naming-only station: no mailbox, code or receipt pin.
import { createHash } from 'node:crypto';
import { afterEach,describe,expect,it } from 'vitest';
import { createFederatedIssuers, memberOperation, nameEnrolment, type Hex, type MemberRequest, type NameIssuerConfig, type Registration } from '../src/issuers.js';
import { createNameIssuerBinding } from '../src/binding.js';
import { fixture,hex } from './fixture.js';

const open:Awaited<ReturnType<typeof fixture>>[] = [];
afterEach(()=> { for (const f of open.splice(0)) f.db.close(); });
const digest=(value:object)=>('0x'+createHash('sha256').update(JSON.stringify(value)).digest('hex')) as Hex;

async function station() {
  const controls={bound:true,slots:0};
  const registration:Registration = {chainId:1,name:'sample.me',registry:hex('3',40),owner:hex('7',40),epoch:0n,
    blockNumber:11n,blockHash:hex('b'),transactionHash:hex('c'),logIndex:1,
    origin:{originChainId:44,credits:hex('1',40),bridge:hex('2',40),originTx:hex('d'),originBlockNumber:9n,
      originBlockHash:hex('e'),paidLogIndex:3,message:hex('a')}};
  const f=await fixture({registration,core:{
    credentialDigestOf:digest,
    parseIssuerDidWeb:did=>({host:did.split(':')[2]!,address:did.split(':')[4]! as Hex}),
    bitstringStatusEntries:i=>[i],
    checkIssuanceProfile:()=>({decision:'match'}),
    createCredentialStatusHistory:origin=>({...origin,events:[]}),
    async allocateStatusListIndex(){return ++controls.slots;},
    async resolveProtectedRole(type,q) {
      if(type!=='NameRegistered') return {decision:'deny'};
      return {decision:'match',checkedAt:q.now,freshUntil:q.now+10,leafDigest:hex('f'),
        path:[{subject:'root',role:'accreditor'},{subject:q.subject,role:'issuer'}]};
    },
    async verifyNameRegistration(reg) {
      return controls.bound ? {ok:true,node:hex('6'),owner:reg.owner,epoch:reg.epoch,binding:hex('5'),
        finalizedBlockHash:hex('7'),finalizedBlockNumber:12n} : {ok:false};
    },
    async issueVcJwt(vc,opts) {
      const context=await opts.evidence({digest:hex('2'),credential_digest:digest(vc),suite:'es256-vc-jose',
        issuer_key_id:opts.facet.keyId,credential_type:opts.facet.credentialTypes[0]!});
      await opts.signer.sign(new TextEncoder().encode(JSON.stringify(vc)),context);
      return JSON.stringify(vc);
    },
  }});
  open.push(f);
  const ids=nameEnrolment(digest,registration);
  Object.assign(f.name,ids);
  Object.assign(f.purchase,ids);
  const full=f.config;
  const cfg:NameIssuerConfig<string> = {
    now:full.now, core:full.core, authorize:full.authorize, current:full.current, settled:full.settled,
    profiles:{NameRegistered:full.profiles.NameRegistered}, vaults:{NameRegistered:full.vaults.NameRegistered},
    custody:{issuanceEvidence:full.custody.issuanceEvidence, signCredential:full.custody.signCredential},
  };
  return {...f,cfg,controls,ids,registration,service:createFederatedIssuers(cfg)};
}

describe('naming-only station',()=>{
  it('issues for an enrolled registration and records the origin act it was bound by',async()=>{
    const f=await station();
    const result=await f.service.registered('registered',f.ids.operationId);
    if (result.state!=='recorded') throw Error('missing enrollment');
    const offer=await f.service.offer('offer',result.offerRef);
    expect(offer.type).toBe('NameRegistered');
    expect(JSON.parse(offer.credential).credentialSubject).toEqual({name:'sample.me',epoch:0});
    expect(f.state.signed).toBe(1);
    expect(f.state.receiptCount).toBe(0);
  });

  it('returns the credential with the registration, the same one a later offer read returns',async()=>{
    const f=await station();
    const result=await f.service.registered('registered',f.ids.operationId);
    if (result.state!=='recorded'||!('delivered' in result)) throw Error('not delivered');
    expect(Object.keys(result.delivered)).toEqual(['credential']);
    expect((await f.service.offer('offer',result.offerRef)).credential).toBe(result.delivered.credential);
    expect(f.state.signed).toBe(1);
  });

  it('returns only the reference when the ledger does not say valid',async()=>{
    for (const status of ['suspended','revoked','unknown'] as const) {
      const f=await station();
      f.names.state.status=status;
      const result=await f.service.registered('registered',f.ids.operationId);
      expect(result.state).toBe('recorded');
      expect(result).not.toHaveProperty('delivered');
    }
  });

  it('refuses ids that do not commit to the registration and origin coordinates',async()=>{
    const f=await station();
    f.registration.origin!.paidLogIndex++;
    expect((await f.service.registered('registered',f.ids.operationId)).state).toBe('refused');
    f.registration.origin!.paidLogIndex--;
    f.registration.origin!.message=hex('9');
    expect((await f.service.registered('registered',f.ids.operationId)).state).toBe('refused');
    f.registration.origin!.message=hex('a');
    f.controls.bound=false;
    expect((await f.service.registered('registered',f.ids.operationId)).state).toBe('refused');
    f.controls.bound=true;
    expect((await f.service.registered('registered',f.ids.operationId)).state).toBe('recorded');
  });

  it('has no mailbox authority and serves only the naming routes',async()=>{
    const f=await station();
    expect(()=>f.service.send('send')).toThrow();
    await expect(f.service.receipt('receipt',crypto.randomUUID())).rejects.toThrow();
    const binding=createNameIssuerBinding(f.cfg);
    for (const path of ['send','confirm','resume','receipt']) {
      const response=await binding.fetch(new Request('https://issuers.internal/'+path,{method:'POST',
        headers:{'content-type':'application/json'},body:JSON.stringify({proof:'send'})}));
      expect(response.status).toBe(403);
    }
  });

  it('refuses a station that carries part of the mailbox authority',async()=>{
    const f=await station();
    expect(()=>createFederatedIssuers({...f.cfg,sendCode:f.config.sendCode} as never)).toThrow();
    expect(()=>createFederatedIssuers({...f.cfg,emailReceipt:f.pin} as never)).toThrow();
    expect(()=>createFederatedIssuers({...f.cfg,profiles:{} } as never)).toThrow();
  });
});

// Spec 465 §4. The member credential is a second type of the naming issuer.
async function members() {
  const f=await station();
  const naming=f.cfg.profiles.NameRegistered;
  const profile={...naming,typeId:'https://catalog.example.invalid/EstateMember',
    pins:{definitionDigest:hex('1'),policyDigest:hex('2')},rootDigest:hex('5'),lifetimeSeconds:30*86400};
  const scope={subject:f.name.subject,estate:f.name.estate,origin:f.name.origin};
  const operationId=memberOperation(digest,scope);
  const request:MemberRequest={...scope,audience:f.name.audience,holder:f.name.holder,request:operationId,operationId,
    validUntil:f.name.validUntil};
  const answers={member:request as object|null,names:null as object|null,fail:false,actions:[] as object[]};
  const cfg:NameIssuerConfig<string>={...f.cfg,
    profiles:{NameRegistered:naming,EstateMember:profile},
    vaults:{NameRegistered:f.cfg.vaults.NameRegistered,EstateMember:f.cfg.vaults.NameRegistered},
    core:{...f.cfg.core,async resolveProtectedRole(type,q) {
      if(type!=='EstateMember') return f.cfg.core.resolveProtectedRole(type,q);
      if(q.purpose!=='estate.member'||q.assurance!=='estate-attested-membership'||q.rootDigest!==profile.rootDigest||
          q.selectors.join(' ')!=='estate origin') return {decision:'deny'};
      return {decision:'match',checkedAt:q.now,freshUntil:q.now+10,leafDigest:hex('8'),
        path:[{subject:'root',role:'accreditor'},{subject:q.subject,role:'issuer'}]};
    }},
    async authorize(proof,action) {
      if(action.purpose!=='estate.member') return answers.names ? structuredClone(answers.names) as never : f.cfg.authorize(proof,action);
      answers.actions.push(action);
      return proof===action.operation && answers.member ? structuredClone(answers.member) as MemberRequest : null;
    },
    custody:{issuanceEvidence:f.cfg.custody.issuanceEvidence,async signCredential(...args) {
      if(answers.fail) throw Error('custody offline');
      return f.cfg.custody.signCredential(...args);
    }},
  };
  const reserved=()=>[...f.names.rows].filter(([k])=>k.startsWith('credential.handoff:reserved:')).map(([,v])=>v as {offerRef:string;type:string});
  return {...f,cfg,profile,scope,request,operationId,answers,reserved,service:createFederatedIssuers(cfg)};
}

describe('member credential on the naming station',()=>{
  it('issues a member credential from the estate attestation, for thirty days, beside the name',async()=>{
    const f=await members();
    const result=await f.service.member('member');
    if (result.state!=='recorded') throw Error('missing member');
    expect(result.offerRef[0]).toBe('b');
    // The caller names no operation. The action the proof is checked against has none either.
    expect(f.answers.actions[0]).toEqual({operation:'member',purpose:'estate.member',issuer:f.profile.account.split(':')[2]});
    const offer=await f.service.offer('offer',result.offerRef);
    expect(offer.type).toBe('EstateMember');
    const vc=JSON.parse(offer.credential);
    expect(vc.credentialSubject).toEqual({id:f.scope.subject,estate:f.scope.estate,origin:f.scope.origin});
    expect(vc.type).toEqual(['VerifiableCredential',f.profile.typeId]);
    expect(vc.holder).toBe(f.scope.subject);
    expect(vc.issuer).toBe(f.cfg.profiles.NameRegistered.did);
    expect(vc.credentialProfile).toEqual(f.profile.pins);
    expect(Date.parse(vc.validUntil)-Date.parse(vc.validFrom)).toBe(30*86400_000);
    // The evidence is the attestation and nothing of one proof.
    const [row]=[...f.names.rows].filter(([k])=>k.startsWith('credential.handoff:reserved:')).map(([,v])=>v as Record<string,any>);
    expect(row!.observation).toEqual({binding:'estate-attestation-v1',operationId:f.operationId,...f.scope,
      audience:f.request.audience,verification:{binding:'estate-attestation-v1'}});
    expect(row!.requestDigest).toBe(digest({subject:f.scope.subject,request:f.operationId,holder:f.request.holder,
      origin:f.scope.origin,audience:f.request.audience,estate:f.scope.estate,operationId:f.operationId}));
    // The name is issued by the same issuer from the same vault and is not disturbed.
    const name=await f.service.registered('registered',f.ids.operationId);
    if (name.state!=='recorded') throw Error('missing name');
    expect(name.offerRef[0]).toBe('a');
    expect((await f.service.offer('offer',name.offerRef)).type).toBe('NameRegistered');
    expect((await f.service.offer('offer',result.offerRef)).type).toBe('EstateMember');
    expect(f.state.signed).toBe(2);
  });

  it('meets the same reservation with a later proof of another validity and seals it',async()=>{
    const f=await members();
    f.answers.fail=true;
    expect((await f.service.member('member')).state).toBe('pending');
    const [first]=f.reserved();
    expect(first!.type).toBe('EstateMember');
    expect(f.state.signed).toBe(0);
    // Twenty minutes later the estate signs a new proof with a new validity.
    f.answers.fail=false;
    f.state.time+=1_200_000;
    f.answers.member={...f.request,validUntil:f.request.validUntil+1_200_000};
    const result=await f.service.member('member');
    expect(result).toEqual({state:'recorded',offerRef:first!.offerRef});
    expect(f.reserved()).toHaveLength(1);
    expect(f.state.signed).toBe(1);
    // A repeat signs nothing more.
    expect(await f.service.member('member')).toEqual(result);
    expect(f.state.signed).toBe(1);
  });

  it('refuses an id that is not the recomputed one, and another estate, origin, subject or audience',async()=>{
    const f=await members();
    const refused=async(patch:object)=>{
      f.answers.member={...f.request,...patch};
      expect((await f.service.member('member')).state).toBe('refused');
    };
    await refused({operationId:hex('c'),request:hex('c')});
    await refused({estate:'second'});
    await refused({origin:'https://second.example'});
    await refused({subject:'eip155:44:'+hex('6',40)});
    await refused({request:f.request.holder});
    await refused({holder:f.operationId});
    await refused({name:'sample.me'});
    await refused({quoteDigest:hex('a'),name:'sample.me'});
    await refused({mailboxVersion:'v1'.padEnd(32,'-')});
    expect(f.reserved()).toHaveLength(0);
    f.answers.member=f.request;
    const issued=await f.service.member('member');
    if (issued.state!=='recorded') throw Error('missing member');
    // The audience is in the reservation and the evidence. Another one is another request.
    await refused({audience:hex('9',40)});
    f.answers.member={...f.request,audience:hex('9',40)};
    await expect(f.service.offer('offer',issued.offerRef)).rejects.toThrow();
    // Another member of the same estate is another reservation and never this offer.
    const other={subject:'eip155:44:'+hex('6',40),estate:f.scope.estate,origin:f.scope.origin};
    const id=memberOperation(digest,other);
    f.answers.member={...f.request,...other,operationId:id,request:id};
    await expect(f.service.offer('offer',issued.offerRef)).rejects.toThrow();
    f.answers.member=f.request;
    expect((await f.service.offer('offer',issued.offerRef)).type).toBe('EstateMember');
    expect(f.state.signed).toBe(1);
  });

  it('never gives a member credential for a name proof, or a name for a member proof',async()=>{
    const f=await members();
    f.answers.member=structuredClone(f.name);
    expect((await f.service.member('member')).state).toBe('refused');
    f.answers.member=f.request;
    f.answers.names=f.request;
    expect((await f.service.registered('registered',f.ids.operationId)).state).toBe('refused');
    expect((await f.service.registered('registered',f.operationId)).state).toBe('refused');
    f.answers.names=null;
    const name=await f.service.registered('registered',f.ids.operationId);
    const issued=await f.service.member('member');
    if (name.state!=='recorded'||issued.state!=='recorded') throw Error('missing credentials');
    // A handle of one type is never read as the other, and an unknown prefix is no type.
    await expect(f.service.offer('offer','b'+name.offerRef.slice(1))).rejects.toThrow();
    await expect(f.service.offer('offer','a'+issued.offerRef.slice(1))).rejects.toThrow();
    await expect(f.service.offer('offer','c'+issued.offerRef.slice(1))).rejects.toThrow();
    expect(f.reserved().map(r=>r.type).sort()).toEqual(['EstateMember','NameRegistered']);
  });

  it('serves /member only where the naming issuer carries the member type',async()=>{
    const f=await members();
    const post=async(cfg:NameIssuerConfig<string>,path:string)=>createNameIssuerBinding(cfg).fetch(new Request('https://issuers.internal/'+path,
      {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({proof:'member'})}));
    const served=await post(f.cfg,'member');
    expect(served.status).toBe(200);
    expect((await served.json() as {state:string}).state).toBe('recorded');
    // A naming station without the type refuses, and so does an operation named by the caller.
    const plain=await station();
    expect((await post(plain.cfg,'member')).status).toBe(200);
    expect(await plain.service.member('member')).toEqual({state:'refused'});
    const named=await createNameIssuerBinding(f.cfg).fetch(new Request('https://issuers.internal/member',{method:'POST',
      headers:{'content-type':'application/json'},body:JSON.stringify({proof:'member',operationId:f.operationId})}));
    expect(named.status).toBe(403);
  });

  it('refuses a member type that is not the naming issuer\'s own second type',async()=>{
    const f=await members();
    const make=(patch:object,rest:object={})=>()=>createFederatedIssuers({...f.cfg,...rest,
      profiles:{...f.cfg.profiles,EstateMember:{...f.profile,...patch}}} as never);
    expect(make({})).not.toThrow();
    expect(make({account:'eip155:1:'+hex('9',40),did:'did:web:issuer9.example.invalid:a:'+hex('9',40)})).toThrow();
    expect(make({keyId:'issuer-key:vc-jose:other'})).toThrow();
    expect(make({publicKeyJwk:f.config.profiles.EmailVerified.publicKeyJwk})).toThrow();
    expect(make({tokenList:'other'})).toThrow();
    expect(make({revocationList:f.profile.revocationList+'2'})).toThrow();
    expect(make({pins:f.cfg.profiles.NameRegistered.pins})).toThrow();
    expect(make({rootDigest:f.cfg.profiles.NameRegistered.rootDigest})).toThrow();
    expect(make({typeId:f.cfg.profiles.NameRegistered.typeId})).toThrow();
    expect(make({},{vaults:{NameRegistered:f.cfg.vaults.NameRegistered}})).toThrow();
    expect(()=>createFederatedIssuers({...f.cfg,profiles:{EstateMember:f.profile},vaults:{EstateMember:f.cfg.vaults.EstateMember}} as never)).toThrow();
  });
});
