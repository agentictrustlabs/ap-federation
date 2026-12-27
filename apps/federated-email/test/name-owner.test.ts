// Spec 464 §4. The relying side's owner check.
import {expect,it} from 'vitest';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {nameEnrolment,type Hex,type Registration} from '@ap-federation/federated-email';
import {verifyOwner} from '../src/name-registration.js';

const word=(c:string,n=64):Hex=>('0x'+c.repeat(n)) as Hex;
const at=1_800_000_000_000;
const registration:Registration={name:'sample.me',registry:word('4',40),chainId:41,owner:word('3',40),epoch:2n,blockNumber:9n,
  blockHash:word('5'),transactionHash:word('6'),logIndex:5,origin:{originChainId:44,credits:word('7',40),bridge:word('9',40),
    originTx:word('1'),originBlockNumber:3n,originBlockHash:word('2'),paidLogIndex:2,message:word('f')}};
const {operationId}=nameEnrolment(digest,registration);
const subject='eip155:44:'+registration.owner;
const input={subject,name:'sample.me',operationId,epoch:2,nowSeconds:at/1000};

it('answers from the chain for the registration an operation id commits to',async()=>{
  const state={owner:registration.owner,reads:0};
  const pointers={async settled(id:Hex){return id===operationId?{subject,registration}:null;}};
  const verify=async(reg:Registration,who:{chainId:number;account:Hex})=>{
    state.reads++;
    expect(who).toEqual({chainId:44,account:registration.owner});
    return state.owner===reg.owner?{ok:true,owner:reg.owner,epoch:reg.epoch}:{ok:false};
  };
  const ask=(patch:object={})=>verifyOwner(pointers,verify,{...input,...patch},()=>at);
  expect(await ask()).toBe(true);
  // The name changed hands, or the registry no longer shows this epoch.
  state.owner=word('8',40);
  expect(await ask()).toBe(false);
  state.owner=registration.owner;
  state.reads=0;
  // None of these reaches the chain.
  expect(await ask({epoch:1})).toBe(false);
  expect(await ask({name:'other.me'})).toBe(false);
  expect(await ask({subject:'eip155:44:'+word('8',40)})).toBe(false);
  expect(await ask({subject:'eip155:45:'+registration.owner})).toBe(false);
  expect(await ask({operationId:word('c')})).toBe(false);
  expect(await ask({nowSeconds:at/1000-60})).toBe(false);
  // A pointer that does not produce its own operation id is not followed.
  expect(await verifyOwner({async settled(){return {subject,registration:{...registration,logIndex:6}};}},verify,input,()=>at)).toBe(false);
  expect(state.reads).toBe(0);
});
