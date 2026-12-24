import {expect,it,vi} from 'vitest';
import {issuerTrustDecisions,issuerTrustWorker,keepEvery,keepFor} from '../src/issuer-trust-worker.js';
import type {Core} from '../src/issuer-trust.js';

vi.mock('cloudflare:workers',()=>({
  WorkerEntrypoint:class {ctx:unknown;env:unknown;constructor(ctx:unknown,env:unknown){this.ctx=ctx;this.env=env;}},
  DurableObject:class {ctx:unknown;env:unknown;constructor(ctx:unknown,env:unknown){this.ctx=ctx;this.env=env;}},
}));

const core={} as Core;
const methods=(prototype:object)=>Object.getOwnPropertyNames(prototype).filter(k=>k!=='constructor').sort();

it('keeps the decision holder to two callable methods and refreshes only while in use',async()=>{
  const Decisions=issuerTrustDecisions(core);
  // Cloudflare registers methods from the compiled prototype. Helpers are true private members.
  expect(methods(Decisions.prototype)).toEqual(['alarm','resolveProtectedRole']);
  let alarm:number|null=null;
  const state={storage:{getAlarm:async()=>alarm,setAlarm:async(at:number)=>{alarm=at;}},waitUntil(){}};
  // No pins: the decision cannot be made. The holder answers undecided and schedules nothing.
  const held=new Decisions(state as never,{EMAIL_TRUST_PINS:'not json'} as never);
  expect(await held.resolveProtectedRole('EmailVerified' as never,{now:1} as never)).toEqual({decision:'indeterminate'});
  expect(alarm).toBeNull();
  await held.alarm!();
  expect(alarm).toBeNull();
  expect(keepEvery).toBeLessThan(25_000);
  expect(keepFor).toBe(600_000);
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
