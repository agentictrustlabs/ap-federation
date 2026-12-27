import {expect,it,vi} from 'vitest';
import type {PublicClient} from 'viem';
import {FinalFacts,finalHeaders,finalReads} from '../src/final-facts.js';

const address='0x17e2e43255a0b38c8ace2b0411b248959c2240eb';
function chain() {
  const state={owner:'0xaa',receiptAt:90n};
  const client={
    getChainId:vi.fn(async()=>7),
    getBlock:vi.fn(async(a?:{blockNumber?:bigint;blockTag?:string})=>({number:a?.blockNumber??100n,hash:'0x'+(a?.blockNumber??'tag')})),
    getTransactionReceipt:vi.fn(async({hash}:{hash:string})=>({status:'success',transactionHash:hash,blockNumber:state.receiptAt,logs:[{logIndex:1}]})),
    readContract:vi.fn(async(_a:{functionName:string;blockNumber?:bigint})=>state.owner),
  };
  return {state,client};
}
const at=(blockNumber?:bigint)=>({address,abi:[],functionName:'owner',args:['0x01'],...(blockNumber===undefined?{}:{blockNumber})}) as never;

it('asks once for a fact at or below the proved head, across verifications',async()=>{
  const {client}=chain(),facts=new FinalFacts();
  for(let verification=0;verification<5;verification++) {
    const read=finalReads(client as unknown as PublicClient,7,'epoch',facts,()=>100);
    await read.getChainId();
    await read.getBlock({blockNumber:90n});
    await read.getTransactionReceipt({hash:'0x02'} as never);
    await read.readContract(at(100n));
  }
  for(const f of Object.values(client))expect(f).toHaveBeenCalledTimes(1);
});

it('sees a new owner at the first head that holds the change',async()=>{
  const {client,state}=chain(),facts=new FinalFacts();
  let head=100;
  const read=finalReads(client as unknown as PublicClient,7,'epoch',facts,()=>head);
  expect(await read.readContract(at(100n))).toBe('0xaa');
  state.owner='0xbb'; head=101;
  expect(await read.readContract(at(101n))).toBe('0xbb');
  expect(await read.readContract(at(100n))).toBe('0xaa');       // what it was then stays what it was
});

it('keeps nothing above the head, by tag, without a height, or before a head is proved',async()=>{
  const {client,state}=chain(),facts=new FinalFacts();
  let head:number|null=null;
  const read=finalReads(client as unknown as PublicClient,7,'epoch',facts,()=>head);
  const all=async()=>{await read.getChainId();await read.getBlock({blockNumber:101n});await read.getBlock({blockTag:'latest'});await read.getBlock();
    await read.readContract(at(101n));await read.readContract(at());await read.getTransactionReceipt({hash:'0x02'} as never);};
  await all(); await all();
  expect(client.getChainId).toHaveBeenCalledTimes(2);
  head=100; state.receiptAt=101n;
  await all(); await all();
  expect(client.getBlock).toHaveBeenCalledTimes(12);
  expect(client.readContract).toHaveBeenCalledTimes(8);
  expect(client.getTransactionReceipt).toHaveBeenCalledTimes(4);
});

it('keeps no error, no wrong chain and no answer of another chain, and hands out copies',async()=>{
  const {client}=chain(),facts=new FinalFacts();
  const read=finalReads(client as unknown as PublicClient,7,'one',facts,()=>100);
  client.readContract.mockRejectedValueOnce(Error('chain_unavailable'));
  await expect(read.readContract(at(90n))).rejects.toThrow();
  expect(await read.readContract(at(90n))).toBe('0xaa');
  client.getChainId.mockResolvedValueOnce(8);
  expect([await read.getChainId(),await read.getChainId()]).toEqual([8,7]);
  await finalReads(client as unknown as PublicClient,7,'two',facts,()=>100).readContract(at(90n));
  expect(client.readContract).toHaveBeenCalledTimes(3);
  const first=await read.getTransactionReceipt({hash:'0x02'} as never);
  first.logs.length=0;
  expect((await read.getTransactionReceipt({hash:'0x02'} as never)).logs).toHaveLength(1);
});

it('keeps sealed headers at or below the head only, and a bounded number of facts',async()=>{
  const header=vi.fn(async(n:number)=>({number:n})),height=vi.fn(async()=>'0x1');
  const read=finalHeaders({header,height,chainId:async()=>'0x7'} as never,'epoch',new FinalFacts(2),()=>100);
  for(const n of [0,0,50,50,101,101])await read.header(n);
  expect(header.mock.calls.map(c=>c[0])).toEqual([0,50,101,101]);
  await read.height();await read.height();
  expect(height).toHaveBeenCalledTimes(2);
  await read.header(60);                                         // the oldest makes room
  await read.header(0);
  expect(header).toHaveBeenCalledTimes(6);
});
