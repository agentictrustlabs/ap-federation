import {afterEach,expect,it,vi} from 'vitest';
import {HEAD_AHEAD_MS,HEAD_ASKED_MS,HEAD_KEPT_MS,HeadAhead,headName,nearChain,takenOver} from '../src/near-chain.js';

const id=(name:string)=>({name,equals:(o:{name:string})=>o.name===name,toString:()=>name}) as unknown as DurableObjectId;
const point={height:9,hash:'0x01',stateRoot:'0x02',timestamp:1,epoch:'ep'} as const;

it('names a new object with a location, never the bare epoch',()=>{
  const get=vi.fn((_:DurableObjectId,_o?:object)=>'object');
  expect(nearChain({idFromName:id,get},'ep')).toBe('object');
  expect(String(get.mock.calls[0]![0])).toBe(headName('ep'));
  expect([headName('ep',0),headName('ep',7)]).toEqual(['ep@wnam','ep@wnam.7']);
  expect(get.mock.calls[0]![1]).toEqual({locationHint:'wnam'});
});

it('takes the proved height from the last object that has one, and never asks itself',async()=>{
  const has:Record<string,typeof point|undefined>={'ep@wnam':{...point,height:12} as never,ep:point},asked:string[]=[];
  const ns={idFromName:id,get:(i:DurableObjectId)=>({stored:async()=>{asked.push(String(i));return has[String(i)];}})};
  expect((await takenOver(ns,id('ep@wnam.7'),'ep'))?.height).toBe(12);
  expect((await takenOver(ns,id('ep@wnam'),'ep'))?.height).toBe(9);
  expect(await takenOver(ns,id('ep'),'ep')).toBeUndefined();
  has['ep@wnam']=undefined;
  expect((await takenOver(ns,id('ep@wnam.7'),'ep'))?.height).toBe(9);
  expect(asked).toEqual(['ep@wnam','ep','ep@wnam','ep']);
});

// Ring 0 spec 466 L16 and L26.
afterEach(()=>{vi.useRealTimers();});
const fresh=()=>undefined;
const slow=(answer:()=>typeof point|null)=>vi.fn(async()=>{await new Promise(r=>setTimeout(r,500));return answer();});

it('one proof answers everyone who asks while it runs, and the next one runs before it is needed',async()=>{
  vi.useFakeTimers();
  let height=1;
  const prove=slow(()=>({...point,height:height++}) as never),heads=new HeadAhead(prove,fresh);
  const all=Promise.all(Array.from({length:6},()=>heads.wanted()));
  await vi.advanceTimersByTimeAsync(500);
  expect((await all).map(h=>h?.height)).toEqual(Array(6).fill(1));
  expect(prove).toHaveBeenCalledTimes(1);
  // The next proof begins one second after the first began. A caller gets the kept head at once meanwhile.
  await vi.advanceTimersByTimeAsync(HEAD_AHEAD_MS-500+100);
  expect(prove).toHaveBeenCalledTimes(2);
  expect((await heads.wanted())?.height).toBe(1);
  await vi.advanceTimersByTimeAsync(400);
  expect((await heads.wanted())?.height).toBe(2);
});
it('stops when nobody asks, and then a caller waits for a new proof',async()=>{
  vi.useFakeTimers();
  const prove=slow(()=>point as never),heads=new HeadAhead(prove,fresh);
  void heads.wanted();
  await vi.advanceTimersByTimeAsync(HEAD_ASKED_MS+HEAD_KEPT_MS);
  const runs=prove.mock.calls.length;
  expect(vi.getTimerCount()).toBe(0);
  await vi.advanceTimersByTimeAsync(60_000);
  expect(prove).toHaveBeenCalledTimes(runs);
  void heads.wanted();
  expect(prove).toHaveBeenCalledTimes(runs+1);
});
it('never gives a head past its age limit, and keeps no refusal',async()=>{
  vi.useFakeTimers();
  let old=false,answer:typeof point|null=point;
  const heads=new HeadAhead(async()=>answer as never,()=>{if(old)throw Error('expired');});
  expect(await heads.current()).toEqual(point);
  old=true;answer=null;
  expect(await heads.current()).toBeNull();
  old=false;
  expect(await heads.current()).toBeNull();
  answer=point;
  expect(await heads.current()).toEqual(point);
});
it('a refused proof ends the earlier head too',async()=>{
  vi.useFakeTimers();
  const answers=[point,null];
  const heads=new HeadAhead(async()=>answers.shift() as never??null,fresh);
  expect(await heads.wanted()).toEqual(point);
  await vi.advanceTimersByTimeAsync(HEAD_AHEAD_MS);
  expect(await heads.current()).toBeNull();
});
// Ring 0 spec 466 L48.
it('a question that names a height is not given a kept head from before it, and is not kept waiting for ever',async()=>{
  vi.useFakeTimers();
  let height=5;
  const prove=slow(()=>({...point,height}) as never),heads=new HeadAhead(prove,fresh);
  const first=heads.wanted();
  await vi.advanceTimersByTimeAsync(500);
  expect((await first)?.height).toBe(5);
  // The fact is in block 6, sealed a moment ago. The kept head is block 5.
  height=6;
  expect((await heads.wanted())?.height).toBe(5);
  const reaching=heads.wanted(6);
  await vi.advanceTimersByTimeAsync(500);
  expect((await reaching)?.height).toBe(6);
  // A height the chain never reaches: the newest proved head, after a bounded time. The caller refuses it itself.
  let done=false;
  const never=heads.wanted(1_000_000).then(h=>{done=true;return h;});
  await vi.advanceTimersByTimeAsync(6_000);
  expect(done).toBe(true);
  expect((await never)?.height).toBe(6);
});
