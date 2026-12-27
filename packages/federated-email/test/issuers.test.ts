import { createHash } from 'node:crypto';
import { afterEach,describe,expect,it } from 'vitest';
import { createFederatedIssuers, verifyEmailReceipt, type Hex } from '../src/index.js';
import { fixture,hex } from './fixture.js';

const open:Awaited<ReturnType<typeof fixture>>[] = [];
afterEach(()=> { for (const f of open.splice(0)) f.db.close(); });

// Deliberately narrow port doubles. test/acceptance.mts runs the same service
// against the actual Core engines and signed profiles.
async function setup() {
  const digest=(value:object)=>('0x'+createHash('sha256').update(JSON.stringify(value)).digest('hex')) as Hex;
  const controls={ grant:true, bound:true, slots:0 };
  const f=await fixture({core:{
    credentialDigestOf:digest,
    parseIssuerDidWeb:did=>({host:did.split(':')[2]!,address:did.split(':')[4]! as Hex}),
    bitstringStatusEntries:i=>[i],
    checkIssuanceProfile:()=>({decision:'match'}),
    createCredentialStatusHistory:origin=>({...origin,events:[]}),
    async allocateStatusListIndex(){return ++controls.slots;},
    async resolveProtectedRole(type,q) {
      if(!controls.grant || q.audience!==hex('8',40) ||
          q.purpose!==(type==='EmailVerified'?'email.connect':'name.register')) return {decision:'deny'};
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
  return {...f,controls};
}

async function post(binding:{fetch(request:Request):Promise<Response>},path:string,body:object) {
  const response=await binding.fetch(new Request('https://issuers.internal/'+path,{
    method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body),
  }));
  expect(response.headers.get('cache-control')).toBe('no-store');
  return response.json();
}

describe('federated issuance and private delivery',()=>{
  it('binds subject before consuming and checks the exact signed handoff on the estate side',async()=>{
    const f=await setup();
    const {challenge}=await post(f.binding,'send',{proof:'send'});
    const original=f.request.subject;
    f.request.subject='eip155:44:'+hex('6',40);
    expect((await f.service.confirm('confirm',challenge,f.state.code)).state).toBe('refused');
    f.request.subject=original;
    const {receiptRef,offerRef}=await post(f.binding,'confirm',{proof:'confirm',challenge,code:f.state.code});
    const {receipt:jwt}=await post(f.binding,'receipt',{proof:'receipt',receiptRef});
    const {request,holder,estate,origin,audience,mailboxVersion}=f.request;
    const expected={request,holder,estate,origin,audience,mailboxVersion,challenge,receiptRef,offerRef};
    expect(await post(f.connect,'verify-receipt',{jwt,expected})).toEqual({verified:true});
    expect(await post(f.binding,'verify-receipt',{jwt,expected})).toEqual({state:'refused'});
    for(const key of Object.keys(expected))
      await expect(verifyEmailReceipt(jwt,f.pin,{...expected,[key]:'different'},f.state.time)).rejects.toThrow();
    const {credential}=await post(f.binding,'offer',{proof:'offer',offerRef});
    expect(JSON.parse(credential)).toMatchObject({id:'urn:uuid:'+offerRef,holder:original,credentialSubject:{mailboxVerified:true}});
    expect(credential).not.toContain(mailboxVersion);
    f.state.time+=300000;
    await expect(f.service.receipt('receipt',receiptRef)).rejects.toThrow();
    expect((await f.service.offer('offer',offerRef)).credential).toBe(credential);
    f.mail.state.status='suspended';
    await expect(f.service.offer('offer',offerRef)).rejects.toThrow();
  });
  it('conserves the two list allocations across failed enrollment and lost response',async()=>{
    const f=await setup();
    const {challenge}=await f.service.send('send');
    f.mail.state.failOn='credential.status:';
    expect((await f.service.confirm('confirm',challenge,f.state.code)).state).toBe('pending');
    expect([...f.mail.rows.keys()].some(k=>k.startsWith('credential.issued:'))).toBe(false);
    f.mail.state.failOn='';
    f.mail.state.loseReply=true;
    expect((await f.make().resume('resume',challenge)).state).toBe('pending');
    const signed=f.state.signed;
    const recovered=await f.make().resume('resume',challenge);
    expect(recovered.state).toBe('recorded');
    expect(await f.service.resume('resume',challenge)).toEqual(recovered);
    expect(f.state.signed).toBe(signed);
    expect(f.controls.slots).toBe(2);
    expect((await f.service.confirm('confirm',challenge,f.state.code)).state).toBe('refused');
    expect([...f.mail.rows.keys()].filter(k=>k.startsWith('credential.issued:'))).toHaveLength(1);
  });
  it('keeps allocated slots through multiple expired attempts and never supersedes a sealed handoff',async()=>{
    const f=await setup();
    const confirm=async()=>{
      const {challenge}=await f.service.send('send');
      return f.make().confirm('confirm',challenge,f.state.code);
    };
    f.state.receiptFail=true;
    expect((await confirm()).state).toBe('pending');
    const first=structuredClone(f.mail.rows);
    f.state.time+=300_000;
    expect((await confirm()).state).toBe('pending');
    f.state.time+=300_000;
    f.state.receiptFail=false;
    const done=await confirm();
    if(done.state!=='recorded')throw Error('no sealed credential');
    expect(f.controls.slots).toBe(6);
    for(const [k,v] of first)expect(f.mail.rows.get(k)).toEqual(v);
    const credential=await f.make().offer('offer',done.offerRef);
    const sealed=structuredClone(f.mail.rows);
    f.state.time+=900_000;
    expect((await confirm()).state).not.toBe('recorded');
    expect(f.mail.rows).toEqual(sealed);
    expect(await f.make().offer('offer',done.offerRef)).toEqual(credential);
    f.mail.state.status='revoked';
    await expect(f.make().offer('offer',done.offerRef)).rejects.toThrow();
  });
  it('rejects a different subject and rolls back a torn successor without consuming new slots',async()=>{
    const f=await setup();
    const confirm=async()=>{
      const {challenge}=await f.service.send('send');
      const result=await f.service.confirm('confirm',challenge,f.state.code);
      expect(result.state).not.toBe('recorded');
      return challenge;
    };
    f.state.receiptFail=true;
    const first=await confirm();
    const rows=structuredClone(f.mail.rows);
    f.state.receiptFail=false;
    f.state.time+=300_000;
    const subject=f.request.subject;
    f.request.subject='eip155:44:'+hex('6',40);
    await confirm();
    expect(f.mail.rows).toEqual(rows);
    f.request.subject=subject;
    f.state.time+=300_000;
    f.mail.state.failOn='credential.handoff:reserved:';
    const next=await confirm();
    expect(f.mail.rows).toEqual(rows);
    f.mail.state.failOn='';
    expect((await f.make().resume('resume',first)).state).toBe('refused');
    expect((await f.make().resume('resume',next)).state).toBe('recorded');
    expect([...f.mail.rows.keys()].filter(k=>k.startsWith('credential.handoff:allocated:'))).toHaveLength(4);
  });
  it('refuses inactive service wires and withdrawn issuer grants before sending',async()=>{
    const f=await setup();
    f.state.active=false;
    await f.service.send('send');
    f.state.active=true;
    f.controls.grant=false;
    await f.service.send('send');
    expect(f.state.code).toBe('');
    expect(f.state.signed).toBe(0);
  });
  it('checks the operation, quote, finalized transaction, holder and epoch again at delivery',async()=>{
    const f=await setup();
    const operation=f.name.operationId;
    expect((await f.service.registered('registered',hex('1'))).state).toBe('refused');
    const original=f.purchase.quoteDigest;
    f.purchase.quoteDigest=hex('5');
    expect((await f.service.registered('registered',operation)).state).toBe('refused');
    f.purchase.quoteDigest=original;
    const result=await f.service.registered('registered',operation);
    if (result.state!=='recorded') throw Error('missing enrollment');
    expect(await f.make().registered('registered',operation)).toEqual(result);
    expect(f.state.signed).toBe(1);
    const read=()=>f.service.offer('offer',result.offerRef);
    expect(JSON.parse((await read()).credential).credentialSubject).toEqual({name:f.name.name,epoch:0});
    f.controls.bound=false;
    await expect(read()).rejects.toThrow();
    f.controls.bound=true;
    f.purchase.registration.epoch=2n;
    await expect(read()).rejects.toThrow();
    f.purchase.registration.epoch=0n;
    f.purchase.registration.logIndex++;
    await expect(read()).rejects.toThrow();
  });

  // Ring 0 spec 466 L53. Asked together, only for a redeemed proof, and judged standing first.
  it('asks for the registration beside the standing, only for a redeemed proof, and records nothing without both',async()=>{
    const f=await setup(),operation=f.name.operationId;
    const seen:string[]=[];
    const {authorize,current,settled}=f.config;
    const settledNow=settled!;
    let gate:Promise<void>|undefined;
    const service=createFederatedIssuers({...f.config,
      async authorize(proof,action){const r=await authorize(proof as string,action);seen.push(r?'redeemed':'refused');return r;},
      async current(...a){seen.push('standing');await gate;return current(...a);},
      async settled(id){seen.push('registration');return settledNow(id);},
    });
    expect((await service.registered('registered',hex('1'))).state).toBe('refused');
    expect(seen).not.toContain('registration'); // the proof names another operation

    seen.length=0;
    let answer!:()=>void;
    gate=new Promise(r=>{answer=r;});
    const asked=service.registered('registered',operation);
    await new Promise(r=>setTimeout(r,5));
    expect(seen[0]).toBe('redeemed');
    expect([...seen].sort()).toEqual(['redeemed','registration','standing']); // both out, neither answered for the other
    f.state.active=false;
    answer();
    expect((await asked).state).toBe('refused'); // a good registration does not stand in for the holder
    gate=undefined;
    f.state.active=true;f.controls.grant=false;
    expect((await service.registered('registered',operation)).state).toBe('refused');
    f.controls.grant=true;f.controls.bound=false;
    expect((await service.registered('registered',operation)).state).toBe('refused');
    expect(f.state.signed).toBe(0);
    expect([...f.mail.rows.keys()].some(k=>k.startsWith('credential.'))).toBe(false);
    f.controls.bound=true;
    expect((await service.registered('registered',operation)).state).toBe('recorded');
    expect(f.state.signed).toBe(1);
  });

  it('has no member type without its profile and serves no member route from an email station',async()=>{
    const f=await setup();
    // Spec 465 §4. The member type exists only on a naming issuer that carries its profile.
    expect(await f.service.member('member')).toEqual({state:'refused'});
    expect((await post(f.binding,'member',{proof:'member'})).state).toBe('refused');
    const {createEmailIssuerBinding}=await import('../src/binding.js');
    const {profiles,vaults,settled:_settled,core,...rest}=f.config;
    const mail=createEmailIssuerBinding({...rest,core:{...core,verifyNameRegistration:undefined},
      profiles:{EmailVerified:profiles.EmailVerified},vaults:{EmailVerified:vaults.EmailVerified}});
    const response=await mail.fetch(new Request('https://issuers.internal/member',{method:'POST',
      headers:{'content-type':'application/json'},body:JSON.stringify({proof:'member'})}));
    expect(response.status).toBe(403);
    // An offer handle with no known type prefix is refused before any read.
    await expect(f.service.offer('offer','c'+crypto.randomUUID().slice(1))).rejects.toThrow();
  });
});
