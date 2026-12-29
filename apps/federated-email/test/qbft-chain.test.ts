// Spec 464 §2. The pin-parameterised reader agrees with the locked Commons
// reader on Commons' own headers, and proves a second chain's blocks.
import {expect,it} from 'vitest';
import * as commons from '../src/commons-qbft.js';
import {qbftChain} from '../src/qbft-chain.js';
import {originChains} from '../src/origin-chains.js';
import {genesis,roundOne,checkpoint as first,next} from './commons-headers.json';
import town from './town-headers.json';
import hn from './hn-town-headers.json';

it('agrees with the locked Commons reader on the Commons archive headers',async()=>{
  const {chainId,genesisHash,deploymentEpoch,validatorSetDigest,validatorCount,firstExcludedHeight,maxAgeMs}=commons.profile;
  const q=qbftChain({chainId,genesisHash:genesisHash as never,deploymentEpoch,validatorSetDigest:validatorSetDigest as never,
    validatorCount,firstExcludedHeight,maxAgeMs},commons.checkpoint);
  const now=Number(next.timestamp);
  const validators=q.checkGenesis(genesis);
  expect(validators).toEqual(commons.checkGenesis(genesis));
  expect(await q.checkBlock(roundOne,1,validators,now)).toEqual(await commons.checkBlock(roundOne,1,validators,now));
  expect(await q.checkBlock(first,4542,validators,now)).toEqual(commons.checkpoint);
  expect(await q.successor(commons.checkpoint,next,validators,now)).toEqual(await commons.successor(commons.checkpoint,next,validators,now));
});

it("proves the pinned town chain and refuses the other chain's headers",async()=>{
  const q=originChains[3432073]!.qbft;
  const now=Number(town.next.timestamp);
  const validators=q.checkGenesis(town.genesis);
  expect(validators.length).toBe(2);
  expect((await q.checkBlock(town.one,1,validators,now)).hash).toBe(town.one.hash);
  expect(await q.checkBlock(town.checkpoint,q.checkpoint.height,validators,now)).toEqual(q.checkpoint);
  expect((await q.successor(q.checkpoint,town.next,validators,now)).hash).toBe(town.next.hash);
  // The block that holds the recorded name payment carries two validator seals.
  expect((await q.checkBlock(town.paid,1361,validators,now)).hash).toBe('0xcc544b276cdd9a8a6b25244cac666cb24b46a6ca63a5373be11551fa2b2eb1db');
  expect(()=>q.checkGenesis(genesis)).toThrow();
  await expect(q.checkBlock(roundOne,1,validators,now)).rejects.toThrow();
  await expect(q.checkBlock({...town.one,stateRoot:town.next.stateRoot},1,validators,now)).rejects.toThrow();
  await expect(q.successor(q.checkpoint,town.one,validators,now)).rejects.toThrow('parent');
  expect(()=>q.requireFresh(q.checkpoint,q.checkpoint.timestamp+299)).not.toThrow();
  expect(()=>q.requireFresh(q.checkpoint,q.checkpoint.timestamp+300)).toThrow();
});

it('accepts the hn-town checkpoint only under its own genesis and validator set',async()=>{
  const ap3=originChains[3436996]!.qbft,ap1=originChains[3432073]!.qbft;
  const validators=ap3.checkGenesis(hn.genesis);
  expect(validators).toHaveLength(2);
  expect(await ap3.checkBlock(hn.checkpoint,ap3.checkpoint.height,validators,ap3.checkpoint.timestamp)).toEqual(ap3.checkpoint);
  expect(()=>ap3.checkGenesis(town.genesis)).toThrow();
  expect(()=>ap1.checkGenesis(hn.genesis)).toThrow();
  await expect(ap3.checkBlock(town.checkpoint,ap1.checkpoint.height,validators,ap3.checkpoint.timestamp)).rejects.toThrow();
});
