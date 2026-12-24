// Read-only live check of spec 464 §2 against both chains. Run by an operator:
//   TOWN_RPC=… TOWN_TOKEN_FILE=… node --import tsx test/name-live.mts
// It reads public chain state for one recorded registration and prints the
// decision. It writes nothing and holds no signing key.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createPublicClient,http,numberToHex,type Hex} from 'viem';
import * as commonsQbft from '../src/commons-qbft.js';
import {originChains} from '../src/origin-chains.js';
import {nameRegistrationVerifier} from '../src/name-registration.js';
import {nameEnrolment} from '@ap-federation/federated-email';
import type {Checkpoint,HeaderReader} from '../src/qbft-chain.js';
import raw from './commons-name-receipt.json' with {type:'json'};
import town from './origin-paid-receipt.json' with {type:'json'};

const digest=(value:object)=>('0x'+createHash('sha256').update(JSON.stringify(value)).digest('hex')) as Hex;
const token=readFileSync(process.env.TOWN_TOKEN_FILE!,'utf8').trim();
const commons=createPublicClient({transport:http(commonsQbft.profile.rpc)});
const origin=createPublicClient({transport:http(process.env.TOWN_RPC!,{fetchOptions:{headers:{authorization:'Bearer '+token}}})});
const headers=(client:typeof commons):HeaderReader=>({
  chainId:()=>client.request({method:'eth_chainId'}),
  height:()=>client.request({method:'eth_blockNumber'}),
  header:async n=>(await client.request({method:'eth_getBlockByNumber',params:[numberToHex(n),false]}))!,
});
// For this check the final block is the live head with its seals verified.
// The deployed station uses the serialized checkpoint object instead.
async function head(read:HeaderReader,q:{checkGenesis(g:never):Hex[];checkBlock(h:never,n:number,v:Hex[],now:number):Promise<Checkpoint>}) {
  const n=Number(BigInt(await read.height() as string));
  const [g,h]=await Promise.all([read.header(0),read.header(n)]);
  return q.checkBlock(h as never,n,q.checkGenesis(g as never),Math.floor(Date.now()/1000)+5);
}
const chain=originChains[3432073]!;
const paid=town.receipt.logs.find(l=>l.address.toLowerCase()===town.credits.toLowerCase())!;
const message=raw.logs[2]!.topics[1] as Hex;
const owner=('0x'+raw.logs[6]!.topics[1]!.slice(26)) as Hex;
const registration={name:'rpedersen-google.me',registry:raw.logs[5]!.address as Hex,chainId:3431798,owner,epoch:0n,
  blockNumber:BigInt(raw.blockNumber),blockHash:raw.blockHash as Hex,transactionHash:raw.transactionHash as Hex,logIndex:5,
  origin:{originChainId:3432073,credits:chain.credits,bridge:chain.bridge,originTx:town.receipt.transactionHash as Hex,
    originBlockNumber:BigInt(town.block.number),originBlockHash:town.block.hash as Hex,paidLogIndex:Number(paid.logIndex),message}};
const verify=nameRegistrationVerifier({
  commons, commonsFinal:()=>head(headers(commons),commonsQbft as never),
  origin:c=>c===chain?{client:origin,headers:headers(origin),final:()=>head(headers(origin),chain.qbft as never)}:null,
  digest, maxFinalityLagSeconds:300,
});
const now=Math.floor(Date.now()/1000);
const ids=nameEnrolment(digest,registration);
const ok=await verify(registration,{chainId:3432073,account:owner},now);
const other=await verify(registration,{chainId:3432073,account:'0x'+'9'.repeat(40) as Hex},now);
const moved=await verify({...registration,origin:{...registration.origin,paidLogIndex:registration.origin.paidLogIndex-1}},{chainId:3432073,account:owner},now);
console.log(JSON.stringify({name:registration.name,operationId:ids.operationId,owner_subject:ok.ok,
  binding:ok.ok?ok.binding:null,finalCommonsBlock:ok.ok?ok.finalizedBlockNumber.toString():null,
  another_subject:other.ok,another_log:moved.ok},null,1));
