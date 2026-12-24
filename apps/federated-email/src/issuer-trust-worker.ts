import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {createIssuerTrust,RecentEndorsements,type Core,type GrantStatus,type Pins} from './issuer-trust.js';
import type {IssuerCore} from '@ap-federation/federated-email';

import type {CommonsFinality} from './commons-qbft.js';

interface Environment {
  COMMONS_QBFT?:CommonsFinality;
  COMMONS_RPC_TOKEN?:string;
  EMAIL_TRUST_PINS:string;
  ROLE_STATUS:GrantStatus;
  /** One holder for the current role decision. Unbound, each caller's copy of the Worker decides for itself. */
  DECISIONS?:DurableObjectNamespace;
}
type Role=Pick<IssuerCore,'resolveProtectedRole'>;
type RoleArgs=Parameters<IssuerCore['resolveProtectedRole']>;
const undecided={decision:'indeterminate' as const};
const trace=(stage:string,ms?:number,left?:number)=>console.log(JSON.stringify({trust:'email',stage,ms,...(left===undefined?{}:{left})}));

// A Worker reached through a service binding runs beside its caller. Memory
// in the Worker is therefore one copy per caller, and each caller paid for its
// own read of the same decision. This object is the one copy.
//
// It decides exactly as the Worker did: the same pins, one final block and
// the two signed status records, kept until 15 seconds before their signed
// freshness ends. While a caller has asked in the last ten minutes it asks
// again every 20 seconds, which starts the read-ahead before the kept
// decision ends. Idle, it reads nothing and holds nothing current.
export const keepEvery=20_000,keepFor=600_000;
export function issuerTrustDecisions(core:Core):new(ctx:DurableObjectState,env:Environment)=>DurableObject<Environment>&Role {
  return class extends DurableObject<Environment> implements Role {
    readonly #recent=new RecentEndorsements();
    #last?:{args:RoleArgs;at:number};
    #decide(...args:RoleArgs) {
      const pins:Pins=JSON.parse(this.env.EMAIL_TRUST_PINS);
      return createIssuerTrust(pins,core,this.env.ROLE_STATUS,{
        commons:this.env.COMMONS_QBFT,readToken:this.env.COMMONS_RPC_TOKEN,recent:this.#recent,
        background:work=>this.ctx.waitUntil(work),trace,
      }).resolveProtectedRole(...args);
    }
    async resolveProtectedRole(...args:RoleArgs) {
      try {
        const out=await this.#decide(...args);
        if(out.decision==='match'){
          this.#last={args,at:Date.now()};
          if(await this.ctx.storage.getAlarm()===null)await this.ctx.storage.setAlarm(Date.now()+keepEvery);
        }
        return out;
      }catch{return undecided;}
    }
    override async alarm() {
      const last=this.#last;
      if(!last||Date.now()-last.at>=keepFor)return;
      const [type,query]=last.args;
      await this.#decide(type,{...query,now:Math.floor(Date.now()/1000)}).then(()=>trace('kept_current'),()=>trace('keep_failed'));
      await this.ctx.storage.setAlarm(Date.now()+keepEvery);
    }
  };
}

// The bundler supplies the pinned Core modules. RPC callers supply only the
// arguments defined in Services['TRUST']. No fetch surface is exposed.
export function issuerTrustWorker(core:Core):new(ctx:ExecutionContext,env:Environment)=>WorkerEntrypoint<Environment>
  & Pick<IssuerCore,"resolveProtectedRole"|"checkIssuanceProfile"> {
  const recent=new RecentEndorsements();
  return class extends WorkerEntrypoint<Environment> {
    override fetch() {return new Response(null,{status:404});}
    async checkIssuanceProfile(...args:Parameters<IssuerCore['checkIssuanceProfile']>) {
      try {
        const pins:Pins=JSON.parse(this.env.EMAIL_TRUST_PINS);
        return await createIssuerTrust(pins,core,this.env.ROLE_STATUS,{
          commons:this.env.COMMONS_QBFT,readToken:this.env.COMMONS_RPC_TOKEN,recent,
        }).checkIssuanceProfile(...args);
      }catch{return {decision:'deny' as const};}
    }
    async resolveProtectedRole(...args:Parameters<IssuerCore['resolveProtectedRole']>) {
      try {
        const held=this.env.DECISIONS;
        if(held)return await (held.get(held.idFromName('email-role-v1')) as unknown as Role).resolveProtectedRole(...args);
        const pins:Pins=JSON.parse(this.env.EMAIL_TRUST_PINS);
        return await createIssuerTrust(pins,core,this.env.ROLE_STATUS,{
          commons:this.env.COMMONS_QBFT,readToken:this.env.COMMONS_RPC_TOKEN,recent,
          background:work=>this.ctx.waitUntil(work),
          trace,
        }).resolveProtectedRole(...args);
      }catch{return {decision:'indeterminate' as const};}
    }
  };
}
