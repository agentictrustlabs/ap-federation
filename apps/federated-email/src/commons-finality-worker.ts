import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {advance,checkpoint,profile,sameLiveHead,type Checkpoint,type CommonsFinality} from './commons-qbft.js';
import {commonsHeaders} from './commons-reader.js';

interface Environment {
  COMMONS_RPC_TOKEN:string;
  CONTINUITY:DurableObjectNamespace<CommonsCheckpoint>;
}

type Refusal={word:string;at:number};

export class CommonsCheckpoint extends DurableObject<Environment> {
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
  async verifiedHead():Promise<Checkpoint|null> {
    return this.ctx.blockConcurrencyWhile(async()=>{
      const storage=this.ctx.storage;
      try {
        return await advance(commonsHeaders(this.env.COMMONS_RPC_TOKEN),{
          load:()=>storage.get<Checkpoint>('head'),
          save:p=>storage.put('head',p),
        },()=>Math.floor(Date.now()/1000));
      }catch(e){
        // Keep only a fixed word: an error's text may carry HTTP client options.
        const word=e instanceof Error&&/^[a-z][a-z0-9_]{2,47}$/.test(e.message)?e.message:'error';
        await storage.put('last-refusal',{word,at:Math.floor(Date.now()/1000)}).catch(()=>undefined);
        return null;
      }
    });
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
    return ns.get(ns.idFromName(profile.deploymentEpoch)).sameLiveHead(point);
  }
  async verifiedHead():Promise<Checkpoint|null> {
    const ns=this.env.CONTINUITY;
    return ns.get(ns.idFromName(profile.deploymentEpoch)).verifiedHead();
  }
  override async scheduled(){await this.verifiedHead();}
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
        const status=await ns.get(ns.idFromName(profile.deploymentEpoch)).status();
        return Response.json({status},{headers});
      }catch{return Response.json({status:null},{status:503,headers});}
    }
    let head:Checkpoint|null=null;
    try {
      const point=await this.verifiedHead();
      // timestamp is the block header's, in unix seconds.
      if(point)head={height:point.height,hash:point.hash,stateRoot:point.stateRoot,timestamp:point.timestamp,epoch:point.epoch};
    }catch{/* an unavailable reader has no head */}
    return Response.json({head},{status:head?200:503,headers:head?headers:{...headers,'retry-after':'10'}});
  }
}
