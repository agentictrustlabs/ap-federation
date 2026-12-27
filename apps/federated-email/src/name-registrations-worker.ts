// Spec 464 §2. The naming station's chain reader. Commons' final block comes
// from the existing serialized checkpoint Worker. Each pinned origin chain has
// its own checkpoint object here, advanced only through verified seals.
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import type {Hex,Registration} from '@ap-federation/federated-email';
import {chainClient,chainHeaders} from './chain-reader.js';
import {CATCH_UP_MS,HeadAhead,NEAR,READ_OBJECTS,nearChain,takenOver,whereAmI} from './near-chain.js';
import {FinalFacts,HeadQuestions,finalHeaders,finalReads} from './final-facts.js';
import {profile as commons,type CommonsFinality} from './commons-qbft.js';
import {nameRegistrationVerifier,verifyOwner} from './name-registration.js';
import {arrived,locateRegistration} from './name-locator.js';
import {commonsCoin} from './origin-chains.js';
import {originChains} from './origin-chains.js';
import type {Checkpoint} from './qbft-chain.js';
import type {NameServices} from './name-worker.js';

interface Environment {
  COMMONS_RPC_TOKEN:string;
  COMMONS_FINALITY:CommonsFinality;
  /** JSON: chain id → {rpc, token}. An origin chain absent here cannot be read. */
  ORIGIN_READS:string;
  ORIGINS:DurableObjectNamespace<OriginCheckpoint>;
  READERS:DurableObjectNamespace<RegistrationReader>;
  /** Only the owner check reads it: operation id → public chain coordinates. */
  POINTERS?:Pick<NameServices['AUTHORITY'],'settled'>;
}
function reads(env:Environment,chainId:number) {
  const all=JSON.parse(env.ORIGIN_READS) as Record<string,{rpc:string;token:string}>;
  const one=Object.hasOwn(all,String(chainId))?all[String(chainId)]:undefined;
  return one&&typeof one.rpc==='string'&&typeof one.token==='string'?one:null;
}

// One proof answers all who ask while it runs, and while checks are being made
// the next one is ready before it is needed (Ring 0 spec 466 L26 and L30).
export class OriginCheckpoint extends DurableObject<Environment> {
  #heads=new Map<number,HeadAhead>();
  async where() {return whereAmI();}
  /** The proved height, for the object that takes over from this one. */
  async stored() {return this.ctx.storage.get<Checkpoint>('head');}
  #of(chainId:number) {
    const chain=Object.hasOwn(originChains,chainId)?originChains[chainId]:undefined;
    if(!chain||!reads(this.env,chainId))return null;
    let heads=this.#heads.get(chainId);
    if(!heads)this.#heads.set(chainId,heads=new HeadAhead(()=>this.#advance(chainId),
      head=>chain.qbft.requireFresh(head,Math.floor(Date.now()/1000))));
    return heads;
  }
  async verifiedHead(chainId:number,atLeast?:number):Promise<Checkpoint|null> {return await this.#of(chainId)?.wanted(atLeast)??null;}
  /** For the timer: one answer, and nothing kept going for later. */
  async currentHead(chainId:number):Promise<Checkpoint|null> {return await this.#of(chainId)?.current()??null;}
  // Only the head keeper calls this, one at a time for a chain.
  async #advance(chainId:number):Promise<Checkpoint|null> {
    const storage=this.ctx.storage,chain=originChains[chainId],read=reads(this.env,chainId);
    if(!chain||!read)return null;
    try {
      // A gap is replayed twelve sealed blocks at a time until there is none.
      for(const until=Date.now()+CATCH_UP_MS;Date.now()<until;){
        const head=await chain.qbft.advance(chainHeaders(read.rpc,read.token),{
          load:async()=>await storage.get<Checkpoint>('head')??await takenOver(this.env.ORIGINS,this.ctx.id,chain.qbft.profile.deploymentEpoch),
          save:p=>storage.put('head',p),
        },()=>Math.floor(Date.now()/1000));
        if(head)return head;
      }
      return null;
    }catch{return null;} // no diagnostics containing HTTP client options
  }
}

const facts=new FinalFacts();
/** What one registration's check asked last time: the questions, not the answers. */
export type Asked=Map<string,Map<number,HeadQuestions>>;
const ASKED=64;
async function verifyRegistration(env:Environment,evidence:Registration,subject:{chainId:number;account:Hex},nowSeconds:number,asked:Asked) {
  const which=`${evidence?.chainId}:${evidence?.transactionHash}:${evidence?.logIndex}:${subject?.chainId}:${subject?.account}`;
  const before=asked.get(which),mine=new Map<number,HeadQuestions>(),raw=new Map<number,ReturnType<typeof chainClient>>();
  const questions=(id:number,client:ReturnType<typeof chainClient>)=>{
    const q=new HeadQuestions(before?.get(id));
    mine.set(id,q);raw.set(id,client);return q;
  };
  // The height each chain proved final in THIS verification. Reads at or
  // below it are kept (final-facts.ts); the heads themselves never are.
  const proved=new Map<number,number>();
  const prove=async(id:number,head:Promise<Checkpoint|null>)=>{
    const point=await head;
    if(point){
      proved.set(id,point.height);
      const client=raw.get(id);
      if(client)mine.get(id)?.ask(client,point.height);
    }
    return point;
  };
  const height=(id:number)=>()=>proved.get(id)??null;
  // The heights this evidence names. A head proved before them cannot answer for it (L48).
  const needs=(n:unknown)=>typeof n==='bigint'&&n>0n&&n<=BigInt(Number.MAX_SAFE_INTEGER)?Number(n):0;
  const ours=chainClient(commons.rpc,env.COMMONS_RPC_TOKEN);
  const verify=nameRegistrationVerifier({
    commons:finalReads(ours,commons.chainId,commons.deploymentEpoch,facts,height(commons.chainId),questions(commons.chainId,ours)) as never,
    commonsFinal:()=>prove(commons.chainId,env.COMMONS_FINALITY.verifiedHead(needs(evidence?.blockNumber))),
    origin(chain) {
      const id=chain.qbft.profile.chainId, read=reads(env,id);
      if(!read)return null;
      const scope=chain.qbft.profile.deploymentEpoch,theirs=chainClient(read.rpc,read.token);
      return {client:finalReads(theirs,id,scope,facts,height(id),questions(id,theirs)) as never,
        headers:finalHeaders(chainHeaders(read.rpc,read.token),scope,facts,height(id)),
        final:()=>prove(id,nearChain(env.ORIGINS,scope).verifiedHead(id,needs(evidence?.origin?.originBlockNumber)))};
    },
    digest:credentialDigestOf,
    maxFinalityLagSeconds:commons.maxAgeMs/1000,
    trace:stage=>console.log(JSON.stringify({registrations:'name',stage})),
  });
  const result=await verify(evidence,subject,nowSeconds);
  if(result.ok){
    asked.delete(which);asked.set(which,mine);
    if(asked.size>ASKED)asked.delete(asked.keys().next().value!);
  }
  return result;
}

type Subject={chainId:number;account:Hex};
// Ring 0 spec 466 L24. A check asks the chains nine questions, a search about
// fourteen, one after another. An entrypoint runs beside its caller, on the
// other side of the country from both chains, so each question cost a crossing.
// These objects live near the chains and only the question and the answer
// cross. They store nothing and decide nothing: the same code, the same pins,
// the same heads. An account's checks share one object, so they share its
// settled facts.
export class RegistrationReader extends DurableObject<Environment> {
  #asked:Asked=new Map();
  async where() {return whereAmI();}
  async verify(evidence:Registration,subject:Subject,nowSeconds:number) {return verifyRegistration(this.env,evidence,subject,nowSeconds,this.#asked);}
  async locate(name:string,subject:Subject,standBy=false) {
    if(standBy&&!await arrived({name,account:subject.account,registry:commonsCoin.registry,
      commons:chainClient(commons.rpc,this.env.COMMONS_RPC_TOKEN)}))return null;
    // A search is followed by an issuance, which first needs both chains'
    // heads. Prove them while the search runs. The answer is not used here.
    const chain=Object.hasOwn(originChains,subject?.chainId)?originChains[subject.chainId]:undefined;
    if(chain)this.ctx.waitUntil(Promise.allSettled([this.env.COMMONS_FINALITY.verifiedHead(),
      nearChain(this.env.ORIGINS,chain.qbft.profile.deploymentEpoch).verifiedHead(chain.qbft.profile.chainId)]));
    const found=await locate(this.env,name,subject);
    // The issuance checks what was found. Check it once now, while the holder
    // signs, so its settled facts are here. This answer is not used either: the
    // issuance makes its own check at its own heads (L30).
    if(found)this.ctx.waitUntil(this.verify(found,subject,Math.floor(Date.now()/1000)).catch(()=>undefined));
    return found;
  }
}
export const readerName=(account:unknown)=>'read-'+
  READ_OBJECTS[parseInt(/^0x[0-9a-f]{39}([0-9a-f])$/i.exec(String(account))?.[1]??'0',16)%READ_OBJECTS.length]+'@'+NEAR;
function reader(env:Environment,account:unknown) {
  const ns=env.READERS;
  return ns.get(ns.idFromName(readerName(account)),{locationHint:NEAR});
}
/** Spec 464 §3. Public coordinates of a name this subject owns, or null.
 * A search of contract state and two blocks' receipts. It grants nothing. */
function locate(env:Environment,name:string,subject:Subject) {
  return locateRegistration({name,subject,
    pins:{commons:commonsCoin,origins:Object.fromEntries(Object.entries(originChains).map(([id,c])=>[id,{credits:c.credits,bridge:c.bridge}]))},
    commons:chainClient(commons.rpc,env.COMMONS_RPC_TOKEN),
    origin:id=>{const read=reads(env,id);return read?chainClient(read.rpc,read.token):null;}});
}

export default class NameRegistrations extends WorkerEntrypoint<Environment> {
  async verifyNameRegistration(evidence:Registration,subject:Subject,nowSeconds:number) {
    return reader(this.env,subject?.account).verify(evidence,subject,nowSeconds);
  }
  async locateName(name:string,subject:Subject,standBy=false) {
    return reader(this.env,subject?.account).locate(name,subject,standBy===true);
  }
  /** Keep each origin checkpoint near its head so a request replays little. */
  override async scheduled() {
    for(const chain of Object.values(originChains)) {
      const {chainId,deploymentEpoch}=chain.qbft.profile;
      for(let i=0;i<8&&!await nearChain(this.env.ORIGINS,deploymentEpoch).currentHead(chainId);i++);
    }
  }
  override async fetch(){return new Response(null,{status:404,headers:{'Cache-Control':'no-store'}});}
}

export class NameOwners extends WorkerEntrypoint<Environment> {
  async verifyOwner(input:Parameters<typeof verifyOwner>[2]) {
    const {POINTERS}=this.env;
    if(!POINTERS)return false;
    return verifyOwner(POINTERS,(evidence,subject,at)=>reader(this.env,subject.account).verify(evidence,subject,at),input);
  }
  override async fetch(){return new Response(null,{status:404,headers:{'Cache-Control':'no-store'}});}
}
