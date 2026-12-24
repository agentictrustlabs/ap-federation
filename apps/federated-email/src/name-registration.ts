// Spec 464 §§2–3. The naming station's `verifyNameRegistration`: Core's
// registry check at a block Commons' consensus proved final, with the
// origin-act reader as its binding. Every reader and pin is the operator's.
// A missing final block on either chain refuses. Nothing weaker is tried.
import {verifyNameRegistration,type NameRegistrationPolicy} from '@agenticprimitives/agent-naming';
import type {Hex} from 'viem';
import type {Registration} from '@ap-federation/federated-email';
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
}
const refused={ok:false} as const;
const point=(p:Checkpoint)=>({number:BigInt(p.height),hash:p.hash,timestamp:BigInt(p.timestamp)});

export function nameRegistrationVerifier(readers:NameRegistrationReaders) {
  return async function verify(evidence:Registration,subject:{chainId:number;account:Hex},nowSeconds:number) {
    try {
      const act=evidence.origin;
      const chain=act && Object.hasOwn(originChains,act.originChainId) ? originChains[act.originChainId] : undefined;
      const origin=chain && readers.origin(chain);
      if (!act || !chain || !origin || evidence.chainId!==commonsCoin.chainId) return refused;
      // One final block per chain for the whole check.
      const [commonsHead,originHead]=await Promise.all([readers.commonsFinal(),origin.final()]);
      if (!commonsHead || !originHead) return refused;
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
          if (finalizedBlock.number!==final.number || finalizedBlock.hash!==final.hash) return null;
          // The block that holds the payment carries the pinned validators' seals.
          const [genesis,header]=await Promise.all([origin.headers.header(0),origin.headers.header(Number(act.originBlockNumber))]);
          const sealed=await chain.qbft.checkBlock(header,Number(act.originBlockNumber),chain.qbft.checkGenesis(genesis),nowSeconds);
          if (sealed.hash!==act.originBlockHash || sealed.height>originHead.height) return null;
          return verifyOriginAct({
            evidence:act, registration:evidence, subject:s, owner,
            pins:{commons:commonsCoin,origins:{[chain.qbft.profile.chainId]:{credits:chain.credits,bridge:chain.bridge}}},
            commons:readers.commons, origin:origin.client,
            commonsFinal:{number:final.number,hash:final.hash},
            originFinal:{number:BigInt(originHead.height),hash:originHead.hash},
            digest:readers.digest,
          });
        },
      });
      if (!result.ok) return refused;
      return {ok:true,node:result.node,owner:result.owner as Hex,epoch:result.epoch,binding:result.binding,
        finalizedBlockHash:result.finalizedBlockHash,finalizedBlockNumber:result.finalizedBlockNumber} as const;
    } catch { return refused; }
  };
}
