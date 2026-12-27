// Spec 464 §3. Finds where a registration happened, from the name alone. It
// reads contract state at a height and the receipts of two blocks. There is no
// log scan (ADR-0012). The answer is a set of public coordinates and grants
// nothing: `verifyNameRegistration` checks every one of them at final blocks
// before the issuer acts on any.
import {decodeEventLog,type Hex,type PublicClient} from 'viem';
import {agentNameRegistryAbi as registryAbi,namehash} from '@agenticprimitives/agent-naming';
import type {Registration} from '@ap-federation/federated-email';
import {originActAbi,type OriginActPins} from './origin-act.js';

type Reader=Pick<PublicClient,'getChainId'|'getBlockNumber'|'getBlock'|'getTransactionReceipt'|'readContract'>;
const same=(a:string,b:string)=>a.toLowerCase()===b.toLowerCase();
/** A block with more transactions than this is not searched. */
const MAX_TRANSACTIONS=64;

/** The first height in [1, head] at which `holds` is true. `holds` must stay
 * true once it is true. Each round asks PROBES heights at once, which the
 * client sends as one request, so the answer takes two to five round trips
 * where halving took fourteen. The first round looks closest to the head: a
 * name is nearly always enrolled moments after it is claimed (spec 466 L17). */
const PROBES=7;
export async function firstHeight(head:bigint,holds:(height:bigint)=>Promise<boolean>) {
  let low=1n,high=head,recent=true;
  while(low<high){
    const span=high-low; // heights in [low, high) are the open question
    const at=new Set<bigint>();
    for(let i=1n;i<=BigInt(PROBES);i++){
      const height=recent?high-(1n<<(i-1n)):low+span*i/BigInt(PROBES+1);
      if(height>=low&&height<high)at.add(height);
    }
    recent=false;
    const heights=[...at].sort((x,y)=>x<y?-1:1);
    const answers=await Promise.all(heights.map(holds));
    const first=answers.indexOf(true);
    if(first>=0)high=heights[first]!;
    const before=first>=0?heights[first-1]:heights.at(-1);
    if(before!==undefined)low=before+1n;
  }
  return low;
}
async function receipts(reader:Reader,height:bigint) {
  const block=await reader.getBlock({blockNumber:height});
  if(!block.hash||block.transactions.length>MAX_TRANSACTIONS)return null;
  const all=await Promise.all(block.transactions.map(hash=>reader.getTransactionReceipt({hash:hash as Hex})));
  return {hash:block.hash,receipts:all.filter(r=>r.status==='success'&&r.blockHash===block.hash)};
}
const decoded=<T,>(read:()=>T)=>{try{return read();}catch{return null;}};

export const STAND_BY_MS=8_000;
const LOOK_AGAIN_MS=150;
/** A name paid for a moment ago arrives with Commons' next block. Wait beside
 * the chain until the registry names this owner, or the time is up (Ring 0
 * spec 466 L44). It decides nothing: the search that follows asks everything. */
export async function arrived(input:{name:string;account:Hex;registry:Hex;commons:Pick<Reader,'readContract'>},
  forMs=STAND_BY_MS,now:()=>number=Date.now) {
  const until=now()+forMs,node=namehash(input.name);
  for(;;){
    const owner=await input.commons.readContract({address:input.registry,abi:registryAbi,functionName:'owner',args:[node]}).catch(()=>null);
    if(typeof owner==='string'&&same(owner,input.account))return true;
    if(now()>=until)return false;
    await new Promise(r=>setTimeout(r,LOOK_AGAIN_MS));
  }
}

export async function locateRegistration(input:{
  name:string; subject:{chainId:number;account:Hex}; pins:OriginActPins;
  commons:Reader; origin(chainId:number):Reader|null;
}):Promise<Registration|null> {
  try {
    const {name,subject,pins}=input;
    const route=Object.hasOwn(pins.origins,subject.chainId)?pins.origins[subject.chainId]:undefined;
    const origin=route&&input.origin(subject.chainId);
    if(!route||!origin||!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.me$/.test(name)||
      !/^0x[0-9a-f]{40}$/.test(subject.account)||subject.chainId===pins.commons.chainId)return null;
    const node=namehash(name);
    const registry=pins.commons.registry;
    const state=(blockNumber:bigint)=>Promise.all([
      input.commons.readContract({address:registry,abi:registryAbi,functionName:'recordState',args:[node],blockNumber}),
      input.commons.readContract({address:registry,abi:registryAbi,functionName:'registeredAt',args:[node],blockNumber}),
    ]);

    // Commons: the block in which this name's current epoch began.
    // Questions that do not wait for each other's answer go together.
    const [commonsId,originId,head,originHead]=await Promise.all([input.commons.getChainId(),origin.getChainId(),
      input.commons.getBlockNumber(),origin.getBlockNumber()]);
    if(commonsId!==pins.commons.chainId||originId!==subject.chainId)return null;
    const now=state(head);
    const [[[live,epoch]],owner,blockNumber]=await Promise.all([now,
      input.commons.readContract({address:registry,abi:registryAbi,functionName:'owner',args:[node],blockNumber:head}),
      // An epoch never goes down, and a registered name keeps a registration time.
      firstHeight(head,async height=>{
        const [[[,at],time],[[,current]]]=await Promise.all([state(height),now]);
        return time!==0n&&at>=current;
      })]);
    if(live!==true||typeof epoch!=='bigint'||!same(owner,subject.account))return null;
    const claimed=await receipts(input.commons,blockNumber);
    if(!claimed)return null;
    const found=claimed.receipts.flatMap(receipt=>receipt.logs.filter(l=>same(l.address,registry)&&l.topics[1]===node).map(log=>({receipt,log})))
      .filter(({log})=>decoded(()=>decodeEventLog({abi:registryAbi,topics:log.topics,data:log.data,strict:true}).eventName)==='NameRegistered');
    const one=found[0];
    if(found.length!==1||!one)return null;
    const messages=one.receipt.logs.filter(l=>same(l.address,pins.commons.bridge))
      .map(l=>decoded(()=>decodeEventLog({abi:originActAbi,topics:l.topics,data:l.data,strict:true})))
      .filter(e=>e?.eventName==='MessageReceived');
    const received=messages[0];
    if(messages.length!==1||received?.eventName!=='MessageReceived'||received.args.srcChain!==BigInt(subject.chainId))return null;
    const message=received.args.hash;

    // The origin chain: the block in which the bridge first held this message.
    const sent=(blockNumber:bigint)=>origin.readContract({address:route.bridge,abi:originActAbi,functionName:'sent',args:[message],blockNumber});
    // The message was sent before Commons received it, so it is at or below a head read before this search.
    const [held,originBlockNumber]=await Promise.all([sent(originHead),firstHeight(originHead,sent)]);
    if(held!==true)return null;
    const paid=await receipts(origin,originBlockNumber);
    if(!paid)return null;
    const payments=paid.receipts.flatMap(receipt=>receipt.logs.filter(l=>same(l.address,route.credits)).map(log=>({receipt,log})))
      .filter(({log})=>{
        const e=decoded(()=>decodeEventLog({abi:originActAbi,topics:log.topics,data:log.data,strict:true}));
        return e?.eventName==='Paid'&&e.args.message===message;
      });
    const payment=payments[0];
    if(payments.length!==1||!payment)return null;
    return {name,registry,chainId:pins.commons.chainId,owner:subject.account,epoch,blockNumber,blockHash:claimed.hash,
      transactionHash:one.receipt.transactionHash,logIndex:one.log.logIndex,
      origin:{originChainId:subject.chainId,credits:route.credits,bridge:route.bridge,originTx:payment.receipt.transactionHash,
        originBlockNumber,originBlockHash:paid.hash,paidLogIndex:payment.log.logIndex,message}};
  } catch { return null; }
}
