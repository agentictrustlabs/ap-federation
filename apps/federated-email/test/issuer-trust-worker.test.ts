import {expect,it,vi} from 'vitest';
import {issuerTrustDecisions,issuerTrustWorker,keepEvery} from '../src/issuer-trust-worker.js';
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
  expect(alarm).toBeGreaterThanOrEqual(before+keepEvery);
});
