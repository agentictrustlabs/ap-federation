import {WorkerEntrypoint} from 'cloudflare:workers';
import {createFacetReader,type FacetCore,type RecentView} from './facet-reader.js';
import type {CommonsFinality} from './commons-qbft.js';

interface Env {
  EMAIL_TRUST_PINS:string;
  EMAIL_FACETS:string;
  COMMONS_RPC_TOKEN:string;
  COMMONS_QBFT:CommonsFinality;
}
export function facetWorker(core:FacetCore):new(ctx:ExecutionContext,env:Env)=>WorkerEntrypoint<Env> & ReturnType<typeof createFacetReader> {
  const recent:RecentView={};
  const open=(env:Env)=>createFacetReader(JSON.parse(env.EMAIL_TRUST_PINS),JSON.parse(env.EMAIL_FACETS),core,
    {commons:env.COMMONS_QBFT,readToken:env.COMMONS_RPC_TOKEN,recent});
  return class extends WorkerEntrypoint<Env> {
    async resolveFacet(...args:Parameters<ReturnType<typeof open>['resolveFacet']>) {
      try{return await open(this.env).resolveFacet(...args);}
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
