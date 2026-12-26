import {afterEach,expect,it,vi} from 'vitest';
import CommonsReader,{CommonsCheckpoint,HEAD_KEPT_MS} from '../src/commons-finality-worker.js';
import {checkpoint,profile} from '../src/commons-qbft.js';

vi.mock('cloudflare:workers',()=>({
  WorkerEntrypoint:class {constructor(_ctx:unknown,public env:unknown){}},
  DurableObject:class {constructor(public ctx:unknown,public env:unknown){}},
}));

const reader=(stub:object)=>{
  const Reader=CommonsReader as unknown as new(ctx:unknown,env:unknown)=>CommonsReader;
  return new Reader({},{CONTINUITY:{idFromName:(name:string)=>name,get:()=>stub}});
};
const object=()=>{
  const values=new Map<string,unknown>();
  const Checkpoint=CommonsCheckpoint as unknown as new(ctx:unknown,env:unknown)=>CommonsCheckpoint;
  const holder=new Checkpoint({
    storage:{get:async(key:string)=>values.get(key),put:async(key:string,value:unknown)=>{values.set(key,value);}},
    blockConcurrencyWhile:(work:()=>Promise<unknown>)=>work(),
  },{}); // no read token: the reader refuses before any request
  return {values,holder};
};
afterEach(()=>{vi.useRealTimers();});
const get=(worker:CommonsReader,path:string,method='GET')=>worker.fetch(new Request('https://finality.test'+path,{method}));
const shared=(response:Response)=>expect(response.headers.get('cache-control')).toBe('no-store');

it('serves the verified head as five public fields with unix seconds',async()=>{
  const response=await get(reader({recentHead:async()=>({...checkpoint,extra:'kept back'})}),'/v1/head');
  expect(response.status).toBe(200);
  shared(response);
  expect(await response.json()).toEqual({head:{height:checkpoint.height,hash:checkpoint.hash,
    stateRoot:checkpoint.stateRoot,timestamp:checkpoint.timestamp,epoch:profile.deploymentEpoch}});
});

it('answers 503 with a null head when there is none or the reader fails, without the error',async()=>{
  for(const recentHead of [async()=>null,async()=>{throw Error('Bearer secret-sentinel');}]) {
    const response=await get(reader({recentHead}),'/v1/head');
    expect(response.status).toBe(503);
    expect(response.headers.get('retry-after')).toBe('10');
    shared(response);
    expect(await response.text()).toBe('{"head":null}');
  }
});

it('publishes the pins and the checkpoint without the node address',async()=>{
  const response=await get(reader({}),'/v1/profile');
  expect(response.status).toBe(200);
  shared(response);
  const {rpc,...pins}=profile;
  const {epoch,...point}=checkpoint;
  const body=await response.text();
  expect(JSON.parse(body)).toEqual({profile:{...pins,checkpoint:point}});
  expect(body).not.toContain(rpc);
  expect(epoch).toBe(pins.deploymentEpoch);
});

it('reports the stored height and only a fixed refusal word',async()=>{
  const {values,holder}=object();
  const worker=reader(holder);
  expect(await (await get(worker,'/v1/status')).json()).toEqual({status:{height:null,refusal:null}});
  expect((await get(worker,'/v1/head')).status).toBe(503);
  values.set('head',checkpoint);
  const response=await get(worker,'/v1/status');
  shared(response);
  const {status}=await response.json() as {status:{height:number;refusal:{word:string;at:number}}};
  expect(status.height).toBe(checkpoint.height);
  expect(status.refusal.word).toMatch(/^[a-z][a-z0-9_]{2,47}$/);
  const failed=await get(reader({status:async()=>{throw Error('offline');}}),'/v1/status');
  expect(failed.status).toBe(503);
  expect(await failed.json()).toEqual({status:null});
});

it('refuses other paths, query strings and methods before reading anything',async()=>{
  const worker=reader({}); // any read would throw
  for(const path of ['/','/v1','/v1/head/','/v1/verified-head','/v1/head?x=1','/v1/profile?x=1']) {
    const response=await get(worker,path);
    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({error:'not_found'});
  }
  for(const path of ['/v1/head','/v1/profile','/v1/status'])for(const method of ['POST','HEAD','DELETE','OPTIONS']) {
    const response=await get(worker,path,method);
    expect(response.status).toBe(405);
    expect(response.headers.get('allow')).toBe('GET');
  }
});

it('adds no method to the service binding surface',()=>{
  expect(Object.getOwnPropertyNames(CommonsReader.prototype).filter(k=>k!=='constructor').sort())
    .toEqual(['fetch','sameLiveHead','scheduled','verifiedHead']);
});

it('starts one verification for many public calls in 15 seconds, and one more after',async()=>{
  vi.useFakeTimers({now:checkpoint.timestamp*1000});
  const {holder}=object();
  const run=vi.spyOn(holder,'verifiedHead').mockResolvedValue(checkpoint);
  const worker=reader(holder);
  const many=()=>Promise.all(Array.from({length:50},async()=>(await get(worker,'/v1/head')).status));
  expect(new Set(await many())).toEqual(new Set([200]));
  vi.advanceTimersByTime(14_999);
  expect(new Set(await many())).toEqual(new Set([200]));
  expect(run).toHaveBeenCalledTimes(1);
  vi.advanceTimersByTime(1);
  await many();
  expect(run).toHaveBeenCalledTimes(2);
});

it('keeps a failed run for the window too',async()=>{
  vi.useFakeTimers({now:checkpoint.timestamp*1000});
  const {holder}=object();
  const run=vi.spyOn(holder,'verifiedHead').mockResolvedValue(null);
  const worker=reader(holder);
  for(let i=0;i<5;i++)expect((await get(worker,'/v1/head')).status).toBe(503);
  expect(run).toHaveBeenCalledTimes(1);
});

it('never serves a kept head past its age limit',async()=>{
  // Verified 5 seconds before the block reaches maxAgeMs.
  vi.useFakeTimers({now:checkpoint.timestamp*1000+profile.maxAgeMs-5000});
  const {holder}=object();
  const run=vi.spyOn(holder,'verifiedHead').mockResolvedValue(checkpoint);
  const worker=reader(holder);
  expect((await get(worker,'/v1/head')).status).toBe(200);
  vi.advanceTimersByTime(5000);
  const stale=await get(worker,'/v1/head');
  expect(stale.status).toBe(503);
  expect(await stale.json()).toEqual({head:null});
  expect(run).toHaveBeenCalledTimes(1);
});

it('leaves the service call to verify every time',async()=>{
  const verifiedHead=vi.fn(async()=>checkpoint),recentHead=vi.fn();
  const worker=reader({verifiedHead,recentHead});
  await worker.verifiedHead();
  await worker.verifiedHead();
  expect(verifiedHead).toHaveBeenCalledTimes(2);
  expect(recentHead).not.toHaveBeenCalled();
});

it('shares one verification among everyone asking and for one block period from its start (Ring 0 spec 466 L16)',async()=>{
  vi.useFakeTimers({now:checkpoint.timestamp*1000+1000});
  const {holder}=object();
  let runs=0,answer:typeof checkpoint|null=checkpoint;
  (holder as unknown as {ctx:{blockConcurrencyWhile:unknown}}).ctx.blockConcurrencyWhile=async(work:()=>Promise<unknown>)=>{
    runs++;await work();await new Promise(r=>setTimeout(r,500));return answer;};
  const ask=async(n:number)=>{const all=Promise.all(Array.from({length:n},()=>holder.verifiedHead()));await vi.advanceTimersByTimeAsync(500);return all;};
  expect(await ask(6)).toEqual(Array(6).fill(checkpoint));
  expect(runs).toBe(1);
  await vi.advanceTimersByTimeAsync(HEAD_KEPT_MS-501);          // 1999 ms from the start
  expect(await holder.verifiedHead()).toEqual(checkpoint);
  expect(runs).toBe(1);
  await vi.advanceTimersByTimeAsync(1);
  answer=null;
  expect(await ask(1)).toEqual([null]);                        // asked again, and a refusal is not kept
  answer=checkpoint;
  expect(await ask(1)).toEqual([checkpoint]);
  expect(runs).toBe(3);
});

it('never gives a kept head past its age limit to a service caller',async()=>{
  vi.useFakeTimers({now:checkpoint.timestamp*1000+profile.maxAgeMs-1000});
  const {holder}=object();
  const answers=[checkpoint,null];
  (holder as unknown as {ctx:{blockConcurrencyWhile:unknown}}).ctx.blockConcurrencyWhile=async(work:()=>Promise<unknown>)=>{await work();return answers.shift()??null;};
  expect(await holder.verifiedHead()).toEqual(checkpoint);
  vi.advanceTimersByTime(1000);                                // still within two seconds, no longer fresh
  expect(await holder.verifiedHead()).toBeNull();
});
