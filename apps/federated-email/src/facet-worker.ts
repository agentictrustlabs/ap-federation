import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {createFacetReader,type FacetCore,type RecentView} from './facet-reader.js';
import type {CommonsFinality} from './commons-qbft.js';

interface Env {
  EMAIL_TRUST_PINS:string;
  EMAIL_FACETS:string;
  COMMONS_RPC_TOKEN:string;
  COMMONS_QBFT:CommonsFinality;
  /** One holder for the verified key view. Unbound, each caller's copy of the Worker keeps its own. */
  VIEWS?:DurableObjectNamespace;
}
type Reader=ReturnType<typeof createFacetReader>;
type Resolve=Pick<Reader,'resolveFacet'>;
const reader=(core:FacetCore,env:Env,recent:RecentView)=>createFacetReader(JSON.parse(env.EMAIL_TRUST_PINS),JSON.parse(env.EMAIL_FACETS),core,
  {commons:env.COMMONS_QBFT,readToken:env.COMMONS_RPC_TOKEN,recent});
const unresolved={ok:false as const,reason:'issuer_key_unresolved' as const};
const trace=(stage:string)=>console.log(JSON.stringify({facets:'email',stage}));

// A Worker reached through a service binding runs beside its caller, so the
// kept view was one copy per caller and a verifier that asks once per saved
// credential always read the chain in full. This object is the one copy.
//
// It resolves a key exactly as the Worker did. Once a key has resolved it
// reads the view again 8 seconds after each read, ahead of the view's own
// end of freshness (at most 30 seconds), so a verifier waits for no chain
// read (spec 463 §3.1). A read takes about 4 seconds and a kept view answers
// for 25. At 15 seconds one failed read left no usable view and the next
// verifier waited for a full read. A failed read is therefore repeated after
// one second. The per-block signed trust record replaces this polling.
export const viewEvery=8_000;
export const viewAgain=1_000;
export function facetViews(core:FacetCore):new(ctx:DurableObjectState,env:Env)=>DurableObject<Env>&Resolve {
  return class extends DurableObject<Env> implements Resolve {
    readonly #recent:RecentView={};
    async resolveFacet(...args:Parameters<Reader['resolveFacet']>) {
      try{
        const out=await reader(core,this.env,this.#recent).resolveFacet(...args);
        if(out.ok&&await this.ctx.storage.getAlarm()===null)await this.ctx.storage.setAlarm(Date.now()+viewEvery);
        return out;
      }catch{return unresolved;}
    }
    override async alarm() {
      // A failed read never ends the schedule.
      const kept=await (async()=>reader(core,this.env,this.#recent).refreshView())().then(()=>true,()=>false);
      trace(kept?'view_kept':'view_not_kept');
      await this.ctx.storage.setAlarm(Date.now()+(kept?viewEvery:viewAgain));
    }
  };
}

export function facetWorker(core:FacetCore):new(ctx:ExecutionContext,env:Env)=>WorkerEntrypoint<Env> & Omit<Reader,'refreshView'> {
  const recent:RecentView={};
  const open=(env:Env)=>reader(core,env,recent);
  return class extends WorkerEntrypoint<Env> {
    async resolveFacet(...args:Parameters<ReturnType<typeof open>['resolveFacet']>) {
      try{
        const held=this.env.VIEWS;
        if(held)return await (held.get(held.idFromName('email-facets-v1')) as unknown as Resolve).resolveFacet(...args);
        return await open(this.env).resolveFacet(...args);
      }
      catch{return {ok:false as const,reason:'issuer_key_unresolved' as const};}
    }
    async liveness(...args:unknown[]){
      if(args.length)throw Error('arguments_refused');
      try{return await open(this.env).liveness();}
      catch{throw Error('issuer_facets_unavailable');}
    }
    async publicationView(...args:unknown[]){
      if(args.length)throw Error('arguments_refused');
      try{return await open(this.env).publicationView();}
      catch{throw Error('issuer_facets_unavailable');}
    }
    async samePublicationHead(...args:Parameters<ReturnType<typeof open>['samePublicationHead']>){
      try{return args.length===1&&await open(this.env).samePublicationHead(...args);}
      catch{return false;}
    }
    override async fetch(){return new Response(null,{status:404});}
  };
}
