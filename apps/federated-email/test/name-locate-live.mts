// Read-only live check of the spec 464 §3 locator. Run by an operator:
//   TOWN_RPC=… TOWN_TOKEN_FILE=… node --import tsx test/name-locate-live.mts <name.me> <owner address>
// It reads public chain state, prints counts and the enrolment ids, and
// writes nothing.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createPublicClient,http,type Hex} from 'viem';
import {nameEnrolment} from '@ap-federation/federated-email';
import {chainClient} from '../src/chain-reader.js';
import * as commonsQbft from '../src/commons-qbft.js';
import {locateRegistration} from '../src/name-locator.js';
import {commonsCoin,originChains} from '../src/origin-chains.js';

const digest=(value:object)=>('0x'+createHash('sha256').update(JSON.stringify(value)).digest('hex')) as Hex;
const [name,account]=process.argv.slice(2) as [string,Hex];
const token=readFileSync(process.env.TOWN_TOKEN_FILE!,'utf8').trim();
let calls=0;
const counted=<T extends object>(client:T)=>new Proxy(client,{get(target,key,self){
  const value=Reflect.get(target,key,self);
  return typeof value==='function'&&['readContract','getBlock','getTransactionReceipt'].includes(String(key))
    ? (...args:unknown[])=>{calls++;return (value as (...a:unknown[])=>unknown).apply(target,args);} : value;
}});
// The public Commons reader, as in name-live.mts. The deployed station reads
// through its own gateway with its token.
const commons=counted(createPublicClient({transport:http(commonsQbft.profile.rpc)}));
const origin=counted(chainClient(process.env.TOWN_RPC!,token));
const started=Date.now();
const found=await locateRegistration({name,subject:{chainId:3432073,account},
  pins:{commons:commonsCoin,origins:{3432073:{credits:originChains[3432073]!.credits,bridge:originChains[3432073]!.bridge}}},
  commons:commons as never,origin:id=>id===3432073?origin as never:null});
console.log(JSON.stringify(found&&{name:found.name,epoch:found.epoch.toString(),commonsBlock:found.blockNumber.toString(),
  logIndex:found.logIndex,originBlock:found.origin!.originBlockNumber.toString(),paidLogIndex:found.origin!.paidLogIndex,
  ...nameEnrolment(digest,found),reads:calls,ms:Date.now()-started},null,1));
