// Spec 464 §§3–4. A naming-only station: no mailbox, code or receipt pin.
import { createHash } from 'node:crypto';
import { afterEach,describe,expect,it } from 'vitest';
import { createFederatedIssuers, nameEnrolment, type Hex, type NameIssuerConfig, type Registration } from '../src/issuers.js';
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
