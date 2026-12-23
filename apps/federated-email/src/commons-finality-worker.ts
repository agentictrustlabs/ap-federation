import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {advance,profile,type Checkpoint,type CommonsFinality} from './commons-qbft.js';
import {commonsHeaders} from './commons-reader.js';

interface Environment {
  COMMONS_RPC_TOKEN:string;
  CONTINUITY:DurableObjectNamespace<CommonsCheckpoint>;
}

export class CommonsCheckpoint extends DurableObject<Environment> {
  async verifiedHead():Promise<Checkpoint|null> {
    return this.ctx.blockConcurrencyWhile(async()=>{
      const storage=this.ctx.storage;
      try {
        return await advance(commonsHeaders(this.env.COMMONS_RPC_TOKEN),{
          load:()=>storage.get<Checkpoint>('head'),
          save:p=>storage.put('head',p),
        },()=>Math.floor(Date.now()/1000));
      }catch{return null;} // no diagnostics containing HTTP client options
    });
  }
}

export default class CommonsReader extends WorkerEntrypoint<Environment> implements CommonsFinality {
  async verifiedHead():Promise<Checkpoint|null> {
    const ns=this.env.CONTINUITY;
    return ns.get(ns.idFromName(profile.deploymentEpoch)).verifiedHead();
  }
  override async scheduled(){await this.verifiedHead();}
  override async fetch(){return new Response(null,{status:404});}
}
