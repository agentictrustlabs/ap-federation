// Spec 464 §3. The locator over the recorded receipts of a real registration
// (Commons block 2838, town block 1361). The chain is a model that answers
// state reads by height and receipts by hash. It has no log query.
import {expect,it} from 'vitest';
import type {Hex} from 'viem';
import {arrived,firstHeight,locateRegistration} from '../src/name-locator.js';
import raw from './commons-name-receipt.json';
import town from './origin-paid-receipt.json';

const person='0xeb6eabdb4b7263e8792aae639b701c518657e878' as Hex;
const message='0x84ab70854d19fe3ed812275c09eec850fafe447afbc2d0f8a9f12e7e157ed8d7' as Hex;
const pins={
  commons:{chainId:3431798,bridge:'0x0c14ea63d0061419792087eded352febb6281ef5' as Hex,desk:'0x1e871c8b530366d86beff757cf3f8d6bd468acef' as Hex,
    registry:'0x17e2e43255a0b38c8ace2b0411b248959c2240eb' as Hex},
  origins:{3432073:{credits:town.credits as Hex,bridge:town.bridge as Hex}},
};
type Raw=typeof raw;
const receipt=(r:Raw)=>({status:r.status==='0x1'?'success' as const:'reverted' as const,transactionHash:r.transactionHash as Hex,
  blockHash:r.blockHash as Hex,blockNumber:BigInt(r.blockNumber),
  logs:r.logs.map(l=>({address:l.address as Hex,topics:l.topics as [Hex,...Hex[]],data:l.data as Hex,logIndex:Number(l.logIndex),
    removed:false,blockNumber:BigInt(l.blockNumber),blockHash:l.blockHash as Hex,transactionHash:l.transactionHash as Hex,transactionIndex:0}))});

function world(change:{owner?:Hex;live?:boolean;extraPaid?:boolean;crowded?:boolean;commonsChain?:number;sent?:boolean}={}) {
  const reads={commons:0,origin:0};
  const claim=receipt(raw), paid=receipt(town.receipt as unknown as Raw);
  const at=claim.blockNumber, originAt=BigInt(town.block.number);
  const commons={
    getChainId:async()=>change.commonsChain??3431798,
    getBlockNumber:async()=>6517n,
    getBlock:async({blockNumber}:{blockNumber:bigint})=>({number:blockNumber,hash:blockNumber===at?claim.blockHash:('0x'+'3'.repeat(64)) as Hex,
      transactions:blockNumber===at?(change.crowded?Array(65).fill(claim.transactionHash):[claim.transactionHash]):[]}),
    getTransactionReceipt:async()=>claim,
    readContract:async({functionName,blockNumber}:{functionName:string;blockNumber:bigint})=>{
      reads.commons++;
      const registered=blockNumber>=at;
      if(functionName==='recordState')return [registered&&change.live!==false,0n] as const;
      if(functionName==='registeredAt')return registered?1798000000n:0n;
      if(functionName==='owner')return change.owner??person;
      throw Error('unexpected read');
    },
  };
  const origin={
    getChainId:async()=>3432073,
    getBlockNumber:async()=>5011n,
    getBlock:async({blockNumber}:{blockNumber:bigint})=>({number:blockNumber,hash:blockNumber===originAt?town.block.hash as Hex:('0x'+'4'.repeat(64)) as Hex,
      transactions:blockNumber===originAt?(change.extraPaid?[paid.transactionHash,('0x'+'5'.repeat(64)) as Hex]:[paid.transactionHash]):[]}),
    getTransactionReceipt:async()=>paid,
    readContract:async({blockNumber}:{blockNumber:bigint})=>{reads.origin++;return change.sent!==false&&blockNumber>=originAt;},
  };
  return {reads,locate:(name='rpedersen-google.me',subject={chainId:3432073,account:person})=>
    locateRegistration({name,subject,pins,commons:commons as never,origin:id=>id===3432073?origin as never:null})};
}

it('finds both transactions of a real registration with a bounded number of state reads',async()=>{
  const w=world();
  const found=await w.locate();
  expect(found).toEqual({name:'rpedersen-google.me',registry:pins.commons.registry,chainId:3431798,owner:person,epoch:0n,
    blockNumber:BigInt(raw.blockNumber),blockHash:raw.blockHash,transactionHash:raw.transactionHash,logIndex:5,
    origin:{originChainId:3432073,credits:town.credits,bridge:town.bridge,originTx:town.receipt.transactionHash,
      originBlockNumber:BigInt(town.block.number),originBlockHash:town.block.hash,
      paidLogIndex:Number(town.receipt.logs.find(l=>l.address.toLowerCase()===town.credits.toLowerCase())!.logIndex),message}});
  // Seven heights a round: two reads of state each on Commons, one on the
  // origin chain. A gateway token may burst 100 reads, and this registration
  // is thousands of blocks old, which is the longest search.
  expect(w.reads.commons).toBeLessThanOrEqual(3+2*7*6);
  expect(w.reads.origin).toBeLessThanOrEqual(1+7*6);
});

it('returns nothing rather than a guess',async()=>{
  const other=('0x'+'9'.repeat(40)) as Hex;
  expect(await world({owner:other}).locate()).toBeNull();                       // someone else owns it now
  expect(await world().locate('rpedersen-google.me',{chainId:3432073,account:other})).toBeNull();
  expect(await world({live:false}).locate()).toBeNull();                        // released or expired
  expect(await world().locate('another-name.me')).toBeNull();                   // no registration of that node in the block
  expect(await world().locate('Rpedersen-Google.me')).toBeNull();
  expect(await world().locate('rpedersen-google.org')).toBeNull();
  expect(await world().locate('rpedersen-google.me',{chainId:999,account:person})).toBeNull(); // not a pinned origin
  expect(await world({commonsChain:1}).locate()).toBeNull();
  expect(await world({sent:false}).locate()).toBeNull();                        // the origin bridge never sent it
  expect(await world({extraPaid:true}).locate()).toBeNull();                    // two payments claim the message
  expect(await world({crowded:true}).locate()).toBeNull();                      // block too large to search
});

it('finds the first height wherever it is, and a recent one in two rounds',async()=>{
  for(const head of [1n,2n,9n,6517n,29_999n])for(const first of new Set([1n,2n,head/3n,head/2n,head-70n,head-3n,head-1n,head])){
    if(first<1n||first>head)continue;
    let rounds=0,waiting=false;
    const found=await firstHeight(head,async height=>{
      expect(height>=1n&&height<head).toBe(true);
      if(!waiting){waiting=true;rounds++;queueMicrotask(()=>{waiting=false;});}
      return height>=first;
    });
    expect(found).toBe(first);
    expect(rounds).toBeLessThanOrEqual(head-first<=8n?2:7);
  }
});

// Ring 0 spec 466 L44: a name paid for a moment ago is waited for beside the chain, for a bounded time.
it('waits for the registry to name this owner, and stops at its limit',async()=>{
  let asked=0;
  const commons=(answers:(Hex|Error)[])=>({readContract:async()=>{const a=answers[Math.min(asked++,answers.length-1)]!;if(a instanceof Error)throw a;return a;}}) as never;
  const input={name:'abc.me',account:person,registry:pins.commons.registry};
  const nobody=('0x'+'0'.repeat(40)) as Hex,other=('0x'+'9'.repeat(40)) as Hex;
  expect(await arrived({...input,commons:commons([nobody,Error('one lost answer'),person])})).toBe(true);
  expect(asked).toBe(3);
  asked=0;let clock=0;
  expect(await arrived({...input,commons:commons([other])},300,()=>clock+=100)).toBe(false);
  expect(asked).toBeLessThan(5);
});
