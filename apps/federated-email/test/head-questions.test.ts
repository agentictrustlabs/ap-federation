// Ring 0 spec 466 L30. A check's questions at the head are asked together; no answer outlives its head.
import {expect,it,vi} from 'vitest';
import {FinalFacts,HeadQuestions,finalReads} from '../src/final-facts.js';

function chain() {
  const s={owner:'alice',open:0,most:0,asked:[] as string[],fail:''};
  const run=async<T,>(what:string,v:()=>T)=>{s.asked.push(what);s.open++;s.most=Math.max(s.most,s.open);await new Promise(r=>setTimeout(r,5));s.open--;if(s.fail===what)throw Error('gone');return v();};
  return {s,client:{getChainId:()=>run('id',()=>3),getTransactionReceipt:()=>run('receipt',()=>null),
    getBlock:(a:{blockNumber:bigint})=>run('block',()=>({number:a.blockNumber,hash:'0x1'})),
    readContract:(a:{functionName:string;blockNumber:bigint})=>run(a.functionName,()=>s.owner+'@'+a.blockNumber)} as never};
}
/** One check: proves a head, then asks three questions in order. */
async function check(client:never,facts:FinalFacts,head:number,before?:HeadQuestions) {
  const q=new HeadQuestions(before),r=finalReads(client as never,3,'x',facts,()=>head,q) as unknown as {readContract(a:object):Promise<string>;getBlock(a:object):Promise<unknown>};
  q.ask(client,head);
  const at={address:'0xAA',abi:[],blockNumber:BigInt(head)};
  const owner=await r.readContract({...at,functionName:'owner',args:[1n]});
  await r.readContract({...at,functionName:'expires',args:[1n]});
  await r.getBlock({blockNumber:BigInt(head)});
  return {owner,q};
}
it('asks one at a time the first time, and together after that',async()=>{
  const {s,client}=chain(),facts=new FinalFacts();
  const first=await check(client,facts,10);
  expect([s.most,s.asked.length]).toEqual([1,3]);
  const next=await check(client,facts,11,first.q);
  expect([s.most,s.asked.length]).toEqual([3,6]);
  expect(next.owner).toBe('alice@11');
  // And the third learns from the second.
  s.most=0;await check(client,facts,12,next.q);expect(s.most).toBe(3);
});
it('NEGATIVE TWIN: a name that changed hands is seen at the next head',async()=>{
  const {s,client}=chain(),facts=new FinalFacts(),first=await check(client,facts,10);
  s.owner='mallory';
  expect((await check(client,facts,11,first.q)).owner).toBe('mallory@11');
});
it('NEGATIVE TWIN: a question that fails fails the check, and is not asked a second way',async()=>{
  const {s,client}=chain(),facts=new FinalFacts(),first=await check(client,facts,10);
  s.fail='owner';s.asked=[];
  await expect(check(client,facts,11,first.q)).rejects.toThrow('gone');
  expect(s.asked.filter(x=>x==='owner')).toHaveLength(1);
});
it('asks nothing before a head is proved, and passes on a question at another height',async()=>{
  const {s,client}=chain(),q=new HeadQuestions((await check(client,new FinalFacts(),10)).q);
  s.asked=[];
  const other=vi.fn(async()=>'asked');
  expect(await q.take('readContract',{address:'0xAA',functionName:'owner',args:[1n],blockNumber:10n},other)).toBe('asked');
  q.ask(client,11);
  expect(await q.take('readContract',{address:'0xAA',functionName:'owner',args:[1n],blockNumber:9n},other)).toBe('asked');
  expect(other).toHaveBeenCalledTimes(2);
});
