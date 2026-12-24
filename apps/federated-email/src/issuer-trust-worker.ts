import {WorkerEntrypoint} from 'cloudflare:workers';
import {createIssuerTrust,RecentEndorsements,type Core,type GrantStatus,type Pins} from './issuer-trust.js';
import type {IssuerCore} from '@ap-federation/federated-email';

import type {CommonsFinality} from './commons-qbft.js';

interface Environment {
  COMMONS_QBFT?:CommonsFinality;
  COMMONS_RPC_TOKEN?:string;
  EMAIL_TRUST_PINS:string;
  ROLE_STATUS:GrantStatus;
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
        const pins:Pins=JSON.parse(this.env.EMAIL_TRUST_PINS);
        return await createIssuerTrust(pins,core,this.env.ROLE_STATUS,{
          commons:this.env.COMMONS_QBFT,readToken:this.env.COMMONS_RPC_TOKEN,recent,
          background:work=>this.ctx.waitUntil(work),
          trace:(stage,ms,left)=>console.log(JSON.stringify({trust:'email',stage,ms,...(left===undefined?{}:{left})})),
        }).resolveProtectedRole(...args);
      }catch{return {decision:'indeterminate' as const};}
    }
  };
}
