// Spec 464 §§2–3. The naming station's `verifyNameRegistration`: Core's
// registry check at a block Commons' consensus proved final, with the
// origin-act reader as its binding. Every reader and pin is the operator's.
// A missing final block on either chain refuses. Nothing weaker is tried.
import {verifyNameRegistration,type NameRegistrationPolicy} from '@agenticprimitives/agent-naming';
import type {Hex} from 'viem';
import {nameEnrolment,type Registration} from '@ap-federation/federated-email';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import {commonsCoin,originChains,type OriginChain} from './origin-chains.js';
import {verifyOriginAct} from './origin-act.js';
import type {Checkpoint,HeaderReader} from './qbft-chain.js';

type Client=NameRegistrationPolicy['client'];
export interface NameRegistrationReaders {
  commons:Client;
  /** Commons' verified head, or null while the reader has no current one. */
  commonsFinal():Promise<Checkpoint|null>;
  /** The reader for one pinned origin chain. Null when this station has none. */
  origin(chain:OriginChain):{client:Client; headers:HeaderReader; final():Promise<Checkpoint|null>}|null;
  digest(value:object):Hex;
  maxFinalityLagSeconds:number;
  /** One fixed word per stage for the operator. Never a value, address or client option. */
  trace?(stage:string):void;
}
const refused={ok:false} as const;
const point=(p:Checkpoint)=>({number:BigInt(p.height),hash:p.hash,timestamp:BigInt(p.timestamp)});

export function nameRegistrationVerifier(readers:NameRegistrationReaders) {
  return async function verify(evidence:Registration,subject:{chainId:number;account:Hex},nowSeconds:number) {
    const trace=(stage:string)=>readers.trace?.(stage);
    let stage='inputs';
    try {
      const act=evidence.origin;
      const chain=act && Object.hasOwn(originChains,act.originChainId) ? originChains[act.originChainId] : undefined;
      const origin=chain && readers.origin(chain);
      if (!act || !chain || !origin || evidence.chainId!==commonsCoin.chainId) { trace('refused_inputs'); return refused; }
      stage='final_heads';
      // One final block per chain for the whole check.
      const [commonsHead,originHead]=await Promise.all([readers.commonsFinal(),origin.final()]);
      if (!commonsHead || !originHead) { trace(commonsHead?'refused_no_origin_head':'refused_no_commons_head'); return refused; }
      stage='registration';
      const final=point(commonsHead);
      // Core asks for the `finalized` tag. On a QBFT chain that is the head
      // whose seals this station verified, never the gateway's own answer.
      const client:Client={
        getChainId:()=>readers.commons.getChainId(),
        getTransactionReceipt:args=>readers.commons.getTransactionReceipt(args),
        readContract:(args=>readers.commons.readContract(args as never)) as Client['readContract'],
        getBlock:(async (args?:{blockTag?:string;blockNumber?:bigint})=>{
          if (args?.blockTag==='finalized') return final;
          if (typeof args?.blockNumber!=='bigint' || args.blockNumber>final.number) throw Error('not_final');
          return readers.commons.getBlock({blockNumber:args.blockNumber});
        }) as Client['getBlock'],
      };
      const result=await verifyNameRegistration(evidence,{
        client, chainId:commonsCoin.chainId, registry:commonsCoin.registry, subject, nowSeconds,
        maxFinalityLagSeconds:readers.maxFinalityLagSeconds,
        async verifyBinding({subject:s,owner,finalizedBlock}) {
          if (finalizedBlock.number!==final.number || finalizedBlock.hash!==final.hash) { trace('binding_other_final_block'); return null; }
          stage='origin_block';
          // The block that holds the payment carries the pinned validators' seals.
          const [genesis,header]=await Promise.all([origin.headers.header(0),origin.headers.header(Number(act.originBlockNumber))]);
          const sealed=await chain.qbft.checkBlock(header,Number(act.originBlockNumber),chain.qbft.checkGenesis(genesis),nowSeconds);
          if (sealed.hash!==act.originBlockHash || sealed.height>originHead.height) { trace(sealed.hash!==act.originBlockHash?'binding_other_origin_block':'binding_origin_block_not_final'); return null; }
          stage='origin_act';
          const bound=await verifyOriginAct({
            evidence:act, registration:evidence, subject:s, owner,
            pins:{commons:commonsCoin,origins:{[chain.qbft.profile.chainId]:{credits:chain.credits,bridge:chain.bridge}}},
            commons:readers.commons, origin:origin.client,
            commonsFinal:{number:final.number,hash:final.hash},
            originFinal:{number:BigInt(originHead.height),hash:originHead.hash},
            digest:readers.digest,
          });
          if(!bound)trace('binding_origin_act_refused');
          stage='registration_after_binding';
          return bound;
        },
      });
      if (!result.ok) { trace('refused_registration_at_'+stage); return refused; }
      return {ok:true,node:result.node,owner:result.owner as Hex,epoch:result.epoch,binding:result.binding,
        finalizedBlockHash:result.finalizedBlockHash,finalizedBlockNumber:result.finalizedBlockNumber} as const;
    } catch { trace('threw_at_'+stage); return refused; }
  };
}

/** Spec 464 §4. What a relying Home asks before it shows a Name Registered
 * credential as current: does this subject still own this name, at this
 * epoch, under the binding the operation id commits to? The pointer only says
 * where to look. Every fact in the answer is read from the two chains now. */
export async function verifyOwner(pointers:{settled(operationId:Hex):Promise<{subject:string;registration:Registration}|null>},
  verify:(evidence:Registration,subject:{chainId:number;account:Hex},nowSeconds:number)=>Promise<{ok:boolean;owner?:Hex;epoch?:bigint}>,
  input:{subject:string;name:string;operationId:string;epoch:number;nowSeconds:number},now=Date.now) {
  try {
    const {subject,name,operationId,epoch,nowSeconds}=input;
    const parts=/^eip155:([1-9]\d{0,15}):(0x(?!0{40}$)[a-f0-9]{40})$/.exec(String(subject));
    const at=Math.floor(now()/1000);
    if(!parts||typeof name!=='string'||typeof operationId!=='string'||!/^0x(?!0{64}$)[a-f0-9]{64}$/.test(operationId)||
      !Number.isSafeInteger(epoch)||epoch<0||!Number.isSafeInteger(nowSeconds)||Math.abs(at-nowSeconds)>15)return false;
    const pointer=await pointers.settled(operationId as Hex);
    if(!pointer)return false;
    const reg=pointer.registration,ids=nameEnrolment(credentialDigestOf,reg);
    const account=parts[2] as Hex,chainId=Number(parts[1]);
    if(ids.operationId!==operationId||pointer.subject!==subject||reg.name!==name||reg.epoch!==BigInt(epoch)||
      reg.owner!==account||reg.origin?.originChainId!==chainId)return false;
    const result=await verify(reg,{chainId,account},at);
    return result.ok===true&&result.owner===account&&result.epoch===reg.epoch;
  }catch{return false;}
}

