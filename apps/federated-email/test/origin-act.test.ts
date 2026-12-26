// Spec 464 §§2, 6. The Commons receipt is the recorded registration of a real
// .me name (block 2838). The origin payment is constructed: same person,
// desk and bridge message as that registration.
import {createHash} from 'node:crypto';
import {expect,it} from 'vitest';
import {encodeAbiParameters,encodeEventTopics,type Hex} from 'viem';
import {originActAbi,verifyOriginAct,type OriginAct,type OriginActPins} from '../src/origin-act.js';
import raw from './commons-name-receipt.json';
import town from './origin-paid-receipt.json';

const digest=(value:object)=>('0x'+createHash('sha256').update(JSON.stringify(value)).digest('hex')) as Hex;
const h=(c:string,n=64)=>('0x'+c.repeat(n)) as Hex;
const person='0xeb6eabdb4b7263e8792aae639b701c518657e878' as Hex;
const message='0x84ab70854d19fe3ed812275c09eec850fafe447afbc2d0f8a9f12e7e157ed8d7' as Hex;
const pins:OriginActPins={
  commons:{chainId:3431798,bridge:'0x0c14ea63d0061419792087eded352febb6281ef5',desk:'0x1e871c8b530366d86beff757cf3f8d6bd468acef',
    registry:'0x17e2e43255a0b38c8ace2b0411b248959c2240eb'},
  origins:{3432073:{credits:h('c',40),bridge:h('b',40)}},
};
const claim={status:'success' as const,transactionHash:raw.transactionHash as Hex,blockHash:raw.blockHash as Hex,
  blockNumber:BigInt(raw.blockNumber),logs:raw.logs.map(l=>({address:l.address as Hex,topics:l.topics as [Hex,...Hex[]],
    data:l.data as Hex,logIndex:Number(l.logIndex),removed:false,blockNumber:BigInt(l.blockNumber),blockHash:l.blockHash as Hex,
    transactionHash:l.transactionHash as Hex,transactionIndex:0}))};
const evidence:OriginAct={originChainId:3432073,credits:h('c',40),bridge:h('b',40),originTx:h('1'),originBlockNumber:2000n,
  originBlockHash:h('2'),paidLogIndex:4,message};
const registration={chainId:3431798,registry:pins.commons.registry,transactionHash:claim.transactionHash,
  blockNumber:claim.blockNumber,blockHash:claim.blockHash,logIndex:5,name:'rpedersen-google.me'};

function world(change:{person?:Hex;service?:Hex;chainId?:bigint;message?:Hex;sent?:boolean;credits?:Hex;
  originStatus?:'success'|'reverted';dropReceived?:boolean;secondClaim?:boolean;originChain?:number}={}) {
  const paidLog={address:change.credits??h('c',40),logIndex:4,removed:false,blockNumber:2000n,blockHash:h('2'),transactionHash:h('1'),
    transactionIndex:0,
    topics:encodeEventTopics({abi:originActAbi,eventName:'Paid',args:{estate:h('5'),rule:h('6'),person:change.person??person}}),
    data:encodeAbiParameters([{type:'uint64'},{type:'address'},{type:'bytes32'},{type:'uint256'},{type:'bytes32'}],
      [change.chainId??3431798n,change.service??pins.commons.desk,h('7'),10_000_000n,change.message??message])};
  const origin={
    getChainId:async()=>change.originChain??3432073,
    getBlock:async({blockNumber}:{blockNumber:bigint})=>({number:blockNumber,hash:blockNumber===2000n?h('2'):h('3')}),
    getTransactionReceipt:async()=>({status:change.originStatus??'success',blockNumber:2000n,blockHash:h('2'),transactionHash:h('1'),logs:[paidLog]}),
    readContract:async()=>change.sent??true,
  };
  let logs=claim.logs;
  if (change.dropReceived) logs=logs.filter(l=>l.logIndex!==2);
  if (change.secondClaim) logs=[...logs,{...logs[7]!,logIndex:8}];
  const commons={
    getChainId:async()=>3431798,
    getBlock:async({blockNumber}:{blockNumber:bigint})=>({number:blockNumber,hash:h('4')}),
    getTransactionReceipt:async()=>({...claim,logs}),
    readContract:async()=>{throw Error('unused');},
  };
  return {origin:origin as never,commons:commons as never};
}
const run=(w:ReturnType<typeof world>,patch:Partial<Parameters<typeof verifyOriginAct>[0]>={})=>verifyOriginAct({
  evidence,registration,subject:{chainId:3432073,account:person},owner:{chainId:3431798,account:person},pins,
  ...w,commonsFinal:{number:5200n,hash:h('4')},originFinal:{number:3600n,hash:h('3')},digest,...patch});

it('binds the origin agent to the Commons owner through its own payment and the bridge message',async()=>{
  const binding=await run(world());
  expect(binding).toMatch(/^0x[0-9a-f]{64}$/);
  expect(await run(world())).toBe(binding);
  expect(await run(world(),{originFinal:{number:3601n,hash:h('3')}})).not.toBe(binding);
});

it('refuses every broken link',async()=>{
  for (const change of [
    {person:h('9',40)},              // someone else sent the payment
    {service:h('9',40)},             // paid another service
    {chainId:1n},                    // paid toward another chain
    {message:h('8')},                // paid for another message
    {sent:false},                    // the origin bridge never sent it
    {credits:h('9',40)},             // a look-alike contract emitted Paid
    {originStatus:'reverted' as const},
    {dropReceived:true},             // claimed on Commons without this message
    {secondClaim:true},              // two claims in one transaction
    {originChain:1},
  ]) expect(await run(world(change)),JSON.stringify(change,(_,v)=>typeof v==='bigint'?v.toString():v)).toBeNull();
});

it('refuses a subject, owner, route or block outside the pinned facts',async()=>{
  const w=world();
  expect(await run(w,{subject:{chainId:3432073,account:h('9',40)}})).toBeNull();
  expect(await run(w,{subject:{chainId:3431798,account:person}})).toBeNull();
  expect(await run(w,{owner:{chainId:1,account:person}})).toBeNull();
  expect(await run(w,{evidence:{...evidence,originChainId:5}})).toBeNull();
  expect(await run(w,{evidence:{...evidence,bridge:h('9',40)}})).toBeNull();
  expect(await run(w,{originFinal:{number:1999n,hash:h('3')}})).toBeNull();
  expect(await run(w,{commonsFinal:{number:2837n,hash:h('4')}})).toBeNull();
  expect(await run(w,{commonsFinal:{number:5200n,hash:h('5')}})).toBeNull();
  expect(await run(w,{registration:{...registration,logIndex:6}})).toBeNull();
  expect(await run(w,{registration:{...registration,name:'other.me'}})).toBeNull();
});

it('accepts the recorded payment and registration of one real name on both chains',async()=>{
  const receipt=town.receipt, block=town.block;
  const format=(r:typeof receipt)=>({status:r.status==='0x1'?'success' as const:'reverted' as const,transactionHash:r.transactionHash as Hex,
    blockHash:r.blockHash as Hex,blockNumber:BigInt(r.blockNumber),logs:r.logs.map(l=>({address:l.address as Hex,
      topics:l.topics as [Hex,...Hex[]],data:l.data as Hex,logIndex:Number(l.logIndex),removed:false}))});
  const real:OriginActPins={commons:pins.commons,origins:{3432073:{credits:town.credits as Hex,bridge:town.bridge as Hex}}};
  const origin={
    getChainId:async()=>3432073,
    getBlock:async({blockNumber}:{blockNumber:bigint})=>({number:blockNumber,hash:blockNumber===BigInt(block.number)?block.hash as Hex:h('3')}),
    getTransactionReceipt:async()=>format(receipt),
    readContract:async()=>true,
  };
  const paid=receipt.logs.find(l=>l.address.toLowerCase()===town.credits.toLowerCase()&&l.data.endsWith(message.slice(2)))!;
  const actual:OriginAct={originChainId:3432073,credits:town.credits as Hex,bridge:town.bridge as Hex,originTx:receipt.transactionHash as Hex,
    originBlockNumber:BigInt(block.number),originBlockHash:block.hash as Hex,paidLogIndex:Number(paid.logIndex),message};
  const w={origin:origin as never,commons:world().commons};
  expect(await run(w,{evidence:actual,pins:real})).toMatch(/^0x[0-9a-f]{64}$/);
  expect(await run(w,{evidence:{...actual,paidLogIndex:actual.paidLogIndex-1},pins:real})).toBeNull();
  expect(await run(w,{evidence:actual,pins:real,subject:{chainId:3432073,account:h('9',40)},owner:{chainId:3431798,account:h('9',40)}})).toBeNull();
});
