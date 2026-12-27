import {CATCH_UP_MS,HeadAhead,nearChain,takenOver,whereAmI} from './near-chain.js';
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {advance,checkpoint,profile,requireFresh,sameLiveHead,type Checkpoint,type CommonsFinality} from './commons-qbft.js';
import {commonsHeaders} from './commons-reader.js';

interface Environment {
  COMMONS_RPC_TOKEN:string;
  CONTINUITY:DurableObjectNamespace<CommonsCheckpoint>;
}

type Refusal={word:string;at:number};
type HttpRun={head:Checkpoint|null;at:number};
const HTTP_RUN_WINDOW_MS=15_000;

export class CommonsCheckpoint extends DurableObject<Environment> {
  #httpRun?:Promise<Checkpoint|null>;

  // For the public route only. Anonymous callers start at most one verification
  // in each window, so they cannot keep this object from the service callers.
  async recentHead():Promise<Checkpoint|null> {
    return this.#httpRun??=this.#keptOrVerified().finally(()=>{this.#httpRun=undefined;});
  }
  async #keptOrVerified():Promise<Checkpoint|null> {
    const kept=await this.ctx.storage.get<HttpRun>('http-run');
    if(kept&&Date.now()-kept.at<HTTP_RUN_WINDOW_MS) {
      // A failed run is kept too. A head past its age limit is never served.
      try {
        if(kept.head)requireFresh(kept.head,Math.floor(Date.now()/1000));
        return kept.head;
      }catch{return null;}
    }
    const head=await this.currentHead();
    await this.ctx.storage.put('http-run',{head,at:Date.now()});
    return head;
  }
  async where() {return whereAmI();}
  /** The proved height, for the object that takes over from this one. */
  async stored() {return this.ctx.storage.get<Checkpoint>('head');}
  // Stored values only. A status read never calls the chain.
  async status():Promise<{height:number|null;refusal:Refusal|null}> {
    const head=await this.ctx.storage.get<Checkpoint>('head');
    return {height:head?.height??null,refusal:(await this.ctx.storage.get<Refusal>('last-refusal'))??null};
  }
  async sameLiveHead(point:Checkpoint) {
    return this.ctx.blockConcurrencyWhile(async()=>{
      try {
        return await sameLiveHead(commonsHeaders(this.env.COMMONS_RPC_TOKEN),
          await this.ctx.storage.get<Checkpoint>('head'),point,()=>Math.floor(Date.now()/1000));
      }catch{return false;}
    });
  }
  // Ring 0 spec 466 L16 and L26: one proof answers all who ask while it runs,
  // and while decisions are being made the next one is ready before it is needed.
  readonly #heads=new HeadAhead(()=>this.#advance(),head=>requireFresh(head,Math.floor(Date.now()/1000)));
  async verifiedHead(atLeast?:number):Promise<Checkpoint|null> {return this.#heads.wanted(atLeast);}
  /** For the timer and the public route: one answer, and nothing kept going for later. */
  async currentHead():Promise<Checkpoint|null> {return this.#heads.current();}
  // Only #heads calls this, one at a time. It does not hold other callers: a
  // kept head is given while the next is being proved.
  async #advance():Promise<Checkpoint|null> {
    const storage=this.ctx.storage;
    try {
      // A pass that saw a block land, or that is still behind, gives no head.
      // The next pass follows at once instead of the caller coming back.
      for(const until=Date.now()+CATCH_UP_MS;Date.now()<until;) {
        const head=await advance(commonsHeaders(this.env.COMMONS_RPC_TOKEN),{
          load:async()=>await storage.get<Checkpoint>('head')??await takenOver(this.env.CONTINUITY,this.ctx.id,profile.deploymentEpoch),
          save:p=>storage.put('head',p),
        },()=>Math.floor(Date.now()/1000));
        if(head)return head;
      }
      return null;
    }catch(e){
      // Keep only a fixed word: an error's text may carry HTTP client options.
      const word=e instanceof Error&&/^[a-z][a-z0-9_]{2,47}$/.test(e.message)?e.message:'error';
      await storage.put('last-refusal',{word,at:Math.floor(Date.now()/1000)}).catch(()=>undefined);
      return null;
    }
  }
}

const headers={'cache-control':'no-store','x-content-type-options':'nosniff','access-control-allow-origin':'*'};

// The public pins, listed one by one. The node address is not one of them.
function publicProfile() {
  const {finality,chainId,genesisHash,deploymentEpoch,validatorSetDigest,validatorCount,
    firstExcludedHeight,maxAgeMs,factory,agentProfileResolver,attestationRegistry}=profile;
  const {height,hash,stateRoot,timestamp}=checkpoint;
  return {finality,chainId,genesisHash,deploymentEpoch,validatorSetDigest,validatorCount,
    firstExcludedHeight,maxAgeMs,factory,agentProfileResolver,attestationRegistry,
    checkpoint:{height,hash,stateRoot,timestamp}};
}

export default class CommonsReader extends WorkerEntrypoint<Environment> implements CommonsFinality {
  async sameLiveHead(point:Checkpoint) {
    const ns=this.env.CONTINUITY;
    return nearChain(ns,profile.deploymentEpoch).sameLiveHead(point);
  }
  /** `atLeast`: the height the caller is about to check a fact at (near-chain.ts `wanted`). */
  async verifiedHead(atLeast?:number):Promise<Checkpoint|null> {
    const ns=this.env.CONTINUITY;
    return nearChain(ns,profile.deploymentEpoch).verifiedHead(atLeast);
  }
  override async scheduled(){
    const object=nearChain(this.env.CONTINUITY,profile.deploymentEpoch);
    for(let i=0;i<8&&!await object.currentHead();i++);
  }
  // Read-only public data for estates in other accounts. No route changes what is verified.
  override async fetch(request:Request) {
    const url=new URL(request.url);
    if(url.search||!['/v1/head','/v1/profile','/v1/status'].includes(url.pathname))
      return Response.json({error:'not_found'},{status:404,headers});
    if(request.method!=='GET')
      return Response.json({error:'method_not_allowed'},{status:405,headers:{...headers,allow:'GET'}});
    if(url.pathname==='/v1/profile')return Response.json({profile:publicProfile()},{headers});
    if(url.pathname==='/v1/status') {
      try {
        const ns=this.env.CONTINUITY;
        const status=await nearChain(ns,profile.deploymentEpoch).status();
        return Response.json({status},{headers});
      }catch{return Response.json({status:null},{status:503,headers});}
    }
    let head:Checkpoint|null=null;
    try {
      const ns=this.env.CONTINUITY;
      const point=await nearChain(ns,profile.deploymentEpoch).recentHead();
      // timestamp is the block header's, in unix seconds.
      if(point)head={height:point.height,hash:point.hash,stateRoot:point.stateRoot,timestamp:point.timestamp,epoch:point.epoch};
    }catch{/* an unavailable reader has no head */}
    return Response.json({head},{status:head?200:503,headers:head?headers:{...headers,'retry-after':'10'}});
  }
}
