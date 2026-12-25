import {expect,it,vi} from 'vitest';
import {issuerTrustDecisions,issuerTrustWorker,keepAfterFailure,keepEvery,pinsFor} from '../src/issuer-trust-worker.js';
import {refreshAhead,type Core} from '../src/issuer-trust.js';

vi.mock('cloudflare:workers',()=>({
  WorkerEntrypoint:class {ctx:unknown;env:unknown;constructor(ctx:unknown,env:unknown){this.ctx=ctx;this.env=env;}},
  DurableObject:class {ctx:unknown;env:unknown;constructor(ctx:unknown,env:unknown){this.ctx=ctx;this.env=env;}},
}));

const core={} as Core;
const methods=(prototype:object)=>Object.getOwnPropertyNames(prototype).filter(k=>k!=='constructor').sort();

it('keeps the decision holder to two callable methods and keeps nothing current before a question has matched',async()=>{
  const Decisions=issuerTrustDecisions(core);
  // Cloudflare registers methods from the compiled prototype. Helpers are true private members.
  expect(methods(Decisions.prototype)).toEqual(['alarm','resolveProtectedRole']);
  let alarm:number|null=null;
  const state={storage:{getAlarm:async()=>alarm,setAlarm:async(at:number)=>{alarm=at;},get:async()=>undefined,put:async()=>{}},waitUntil(){}};
  // No pins: the decision cannot be made. The holder answers undecided and schedules nothing.
  const held=new Decisions(state as never,{EMAIL_TRUST_PINS:'not json'} as never);
  expect(await held.resolveProtectedRole('EmailVerified' as never,{now:1} as never)).toEqual({decision:'indeterminate'});
  expect(alarm).toBeNull();
  await held.alarm!();
  expect(alarm).toBeNull();
  // The read-ahead window opens 35 seconds before the end and a decision answers until 15 before it.
  // The question and a 6 second read must both fit between the two.
  expect(keepEvery/1000+6).toBeLessThan(refreshAhead);
});

it('sends every caller to the one holder when it is bound',async()=>{
  const Worker=issuerTrustWorker(core);
  const asked:unknown[]=[];
  const namespace={idFromName:(name:string)=>name,get:(id:string)=>({resolveProtectedRole:async(...args:unknown[])=>{
    asked.push([id,...args]);return {decision:'deny'};}})};
  const worker=new Worker({} as never,{DECISIONS:namespace,EMAIL_TRUST_PINS:'not json'} as never);
  expect(await worker.resolveProtectedRole('EmailVerified' as never,{now:7} as never)).toEqual({decision:'deny'});
  expect(asked).toEqual([['email-role-v1','EmailVerified',{now:7}]]);
  // A holder that cannot be reached is an undecided answer, never a local decision.
  const broken=new Worker({} as never,{DECISIONS:{idFromName:()=>'x',get:()=>({resolveProtectedRole:async()=>{throw Error('down');}})},
    EMAIL_TRUST_PINS:'not json'} as never);
  expect(await broken.resolveProtectedRole('EmailVerified' as never,{now:7} as never)).toEqual({decision:'indeterminate'});
});

it('keeps the stored question current after a restart, whatever the read answers',async()=>{
  const Decisions=issuerTrustDecisions(core);
  let alarm:number|null=null;
  const state={storage:{getAlarm:async()=>alarm,setAlarm:async(at:number)=>{alarm=at;},
    get:async(key:string)=>key==='question'?['EmailVerified',{now:1}]:undefined,put:async()=>{}},waitUntil(){}};
  // A new instance has no memory. The alarm reads the stored question, asks it again and schedules the next read.
  const held=new Decisions(state as never,{EMAIL_TRUST_PINS:'not json'} as never);
  const before=Date.now();
  await held.alarm!();
  // This read reached no decision (the pins are not readable). The next one waits,
  // so that refused reads cannot spend the status signer's request limit.
  expect(alarm).toBeGreaterThanOrEqual(before+keepAfterFailure);
  expect(keepAfterFailure).toBeGreaterThan(keepEvery*4);
});

// Spec 465 §4. The member type has its own pins setting and its own holder.
it('sends a member question to the member holder and answers nothing for it without its pins',async()=>{
  const Worker=issuerTrustWorker(core);
  const asked:unknown[]=[];
  const namespace={idFromName:(name:string)=>name,get:(id:string)=>({resolveProtectedRole:async(...args:unknown[])=>{
    asked.push([id,args[0]]);return {decision:'deny'};}})};
  const held=new Worker({} as never,{DECISIONS:namespace,EMAIL_TRUST_PINS:'not json'} as never);
  for(const type of ['EstateMember','NameRegistered','EmailVerified','Other'])
    await held.resolveProtectedRole(type as never,{now:7} as never);
  expect(asked).toEqual([['member-role-v1','EstateMember'],['email-role-v1','NameRegistered'],['email-role-v1','EmailVerified'],['email-role-v1','Other']]);
  // No member pins: undecided for the role and a denial for the profile. The other pins are never used for it.
  const station=(name?:string)=>JSON.stringify({station:name});
  const env={EMAIL_TRUST_PINS:station('names')};
  const worker=new Worker({waitUntil(){}} as never,env as never);
  expect(await worker.resolveProtectedRole('EstateMember' as never,{now:7} as never)).toEqual({decision:'indeterminate'});
  expect(await worker.checkIssuanceProfile('EstateMember' as never,{} as never,{} as never)).toEqual({decision:'deny'});
  const Decisions=issuerTrustDecisions(core);
  let alarm:number|null=null;
  const state={storage:{getAlarm:async()=>alarm,setAlarm:async(at:number)=>{alarm=at;},get:async()=>undefined,put:async()=>{}},waitUntil(){}};
  expect(await new Decisions(state as never,env as never).resolveProtectedRole('EstateMember' as never,{now:1} as never)).toEqual({decision:'indeterminate'});
  expect(alarm).toBeNull();
});

it('takes each type\'s pins from its own setting and refuses a setting that holds the other station',()=>{
  const station=(name?:string)=>JSON.stringify({station:name,marker:name??'email'});
  const env={EMAIL_TRUST_PINS:station('names'),MEMBER_TRUST_PINS:station('member')} as never;
  expect(pinsFor(env,'EstateMember')).toMatchObject({station:'member'});
  expect(pinsFor(env,'NameRegistered')).toMatchObject({station:'names'});
  expect(pinsFor({EMAIL_TRUST_PINS:station()} as never,'EmailVerified')).toMatchObject({marker:'email'});
  // Any other type is asked of the station's own pins, which deny it.
  expect(pinsFor(env,'Other')).toMatchObject({station:'names'});
  expect(()=>pinsFor({EMAIL_TRUST_PINS:station('names')} as never,'EstateMember')).toThrow();
  expect(()=>pinsFor({EMAIL_TRUST_PINS:station('names'),MEMBER_TRUST_PINS:station('names')} as never,'EstateMember')).toThrow();
  expect(()=>pinsFor({EMAIL_TRUST_PINS:station('member'),MEMBER_TRUST_PINS:station('member')} as never,'NameRegistered')).toThrow();
  expect(()=>pinsFor({EMAIL_TRUST_PINS:station('member')} as never,'EmailVerified')).toThrow();
});
