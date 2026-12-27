import {expect,it,vi} from 'vitest';
vi.mock('cloudflare:workers',()=>({
  DurableObject:class{ctx:unknown;env:unknown;constructor(ctx:unknown,env:unknown){this.ctx=ctx;this.env=env;}},
  WorkerEntrypoint:class{ctx:unknown;env:unknown;constructor(ctx:unknown,env:unknown){this.ctx=ctx;this.env=env;}},
}));
import {facetViews,facetWorker,viewAgain,viewEvery} from '../src/facet-worker.js';

const core={} as never;
const methods=(prototype:object)=>Object.getOwnPropertyNames(prototype).filter(k=>k!=='constructor').sort();
const context={issuerDid:'did:web:x',issuerAddress:'0x'+'1'.repeat(40),kid:'did:web:x#k'} as never;

it('keeps the view holder to two callable methods and schedules nothing before a key resolved',async()=>{
  const Views=facetViews(core);
  expect(methods(Views.prototype)).toEqual(['alarm','resolveFacet']);
  let alarm:number|null=null;
  const state={storage:{getAlarm:async()=>alarm,setAlarm:async(at:number)=>{alarm=at;}}};
  // No pins: nothing resolves. The holder refuses and schedules nothing.
  const held=new Views(state as never,{EMAIL_TRUST_PINS:'not json',EMAIL_FACETS:'not json'} as never);
  expect(await held.resolveFacet('k',context)).toEqual({ok:false,reason:'issuer_key_unresolved'});
  expect(alarm).toBeNull();
  // A running schedule continues after a failed read, and asks again soon.
  const before=Date.now();
  await held.alarm!();
  expect(alarm).toBeGreaterThanOrEqual(before+viewAgain);
  expect(alarm).toBeLessThan(before+viewEvery);
  // Two reads in a row can fail before a kept view (25 seconds) ends.
  expect(viewEvery+2*(4_000+viewAgain)).toBeLessThan(25_000);
});

it('sends key resolution to the one holder when it is bound and never exposes the refresh',async()=>{
  const Worker=facetWorker(core);
  expect(methods(Worker.prototype)).not.toContain('refreshView');
  const asked:unknown[]=[];
  const namespace={idFromName:(name:string)=>name,get:(id:string)=>({resolveFacet:async(...args:unknown[])=>{
    asked.push([id,...args]);return {ok:false,reason:'issuer_key_unresolved'};}})};
  const worker=new Worker({} as never,{VIEWS:namespace,EMAIL_TRUST_PINS:'not json',EMAIL_FACETS:'not json'} as never);
  expect(await worker.resolveFacet('k',context)).toEqual({ok:false,reason:'issuer_key_unresolved'});
  expect(asked).toEqual([['email-facets-v1','k',context]]);
  // A holder that cannot be reached is a refusal, never a local read.
  const broken=new Worker({} as never,{VIEWS:{idFromName:()=>'x',get:()=>({resolveFacet:async()=>{throw Error('down');}})},
    EMAIL_TRUST_PINS:'not json',EMAIL_FACETS:'not json'} as never);
  expect(await broken.resolveFacet('k',context)).toEqual({ok:false,reason:'issuer_key_unresolved'});
});
