import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {createIssuerTrust,RecentEndorsements,type Core,type GrantStatus,type Pins} from './issuer-trust.js';
import type {IssuerCore} from '@ap-federation/federated-email';
import type {ChangeApprover} from './status-change.js';

import type {CommonsFinality} from './commons-qbft.js';

interface Environment {
  COMMONS_QBFT?:CommonsFinality;
  COMMONS_RPC_TOKEN?:string;
  EMAIL_TRUST_PINS:string;
  /** Spec 465 §4. The pins of the naming issuer's member type (station `member`). Absent, that type has no answer. */
  MEMBER_TRUST_PINS?:string;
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
// freshness ends. Once a caller's question has matched, the object asks the
// same question again every 5 seconds. While the kept decision answers, that
// costs nothing: no chain read and no status record. Its purpose is to start
// the read-ahead as soon as the kept decision enters its last 35 seconds. A
// read takes about 6 seconds and a decision stops answering 15 seconds before
// its end. Asked every 20 seconds, the read-ahead could start as late as one
// second before that, and the next caller waited for the whole read. The
// question is stored, so the object keeps the decision current across
// restarts and idle hours (spec 463 §3.1). The cost is one read of the final
// block and two status records about every 30 seconds. The per-block signed
// trust record replaces this polling.
export const keepEvery=5_000;
// After a read that reached no decision the object waits before it asks again.
// The status host signs through a key service that limits each caller to 15
// requests a minute. Asking every 5 seconds after a refusal spent that limit,
// so the next read was refused as well, and no decision was ever kept. Two
// kept decisions at one station (spec 465 §4) made that state permanent.
export const keepAfterFailure=25_000;
// A decision is kept current only while callers ask: for this long after the
// last question. Kept around the clock, two decisions at one station asked the
// status signer for more than its request limit allows, with nobody waiting.
// The member decision is not kept at all. It is read when it is asked for.
export const keepWhileAsked=180_000;
const question=([type,query]:RoleArgs)=>JSON.stringify([type,{...query,now:0}]);
// One set of pins per type, chosen by the type asked about and never by the
// query. The name of the setting and the station inside it must agree.
const member='EstateMember';
export function pinsFor(env:Environment,type:unknown):Pins {
  const forMember=type===member;
  const text=forMember?env.MEMBER_TRUST_PINS:env.EMAIL_TRUST_PINS;
  if(typeof text!=='string')throw Error('trust_unavailable');
  const pins:Pins=JSON.parse(text);
  if((pins.station==='member')!==forMember)throw Error('trust_unavailable');
  return pins;
}
export function issuerTrustDecisions(core:Core):new(ctx:DurableObjectState,env:Environment)=>DurableObject<Environment>&Role {
  return class extends DurableObject<Environment> implements Role {
    readonly #recent=new RecentEndorsements();
    #last?:RoleArgs;
    #asked=0;
    #decide(...args:RoleArgs) {
      const pins=pinsFor(this.env,args[0]);
      return createIssuerTrust(pins,core,this.env.ROLE_STATUS,{
        commons:this.env.COMMONS_QBFT,readToken:this.env.COMMONS_RPC_TOKEN,recent:this.#recent,
        background:work=>this.ctx.waitUntil(work),trace,
      }).resolveProtectedRole(...args);
    }
    async resolveProtectedRole(...args:RoleArgs) {
      try {
        const out=await this.#decide(...args);
        if(out.decision==='match'){
          if(!this.#last||question(this.#last)!==question(args))await this.ctx.storage.put('question',args);
          this.#last=args;
          this.#asked=Date.now();
          if(args[0]!==member&&await this.ctx.storage.getAlarm()===null)await this.ctx.storage.setAlarm(Date.now()+keepEvery);
        }
        return out;
      }catch{return undecided;}
    }
    override async alarm() {
      const last=this.#last??=await this.ctx.storage.get<RoleArgs>('question');
      // No caller since this object started, or none for a while: stop. The next question starts it again.
      if(!last||last[0]===member||Date.now()-this.#asked>keepWhileAsked)return;
      const [type,query]=last;
      // A failed read never ends the schedule.
      const kept=await (async()=>this.#decide(type,{...query,now:Math.floor(Date.now()/1000)}))().then(out=>out.decision==='match',()=>false);
      trace(kept?'kept_current':'keep_failed');
      await this.ctx.storage.setAlarm(Date.now()+(kept?keepEvery:keepAfterFailure));
    }
  };
}

// The bundler supplies the pinned Core modules. RPC callers supply only the
// arguments defined in Services['TRUST']. No fetch surface is exposed.
export function issuerTrustWorker(core:Core):new(ctx:ExecutionContext,env:Environment)=>WorkerEntrypoint<Environment>
  & Pick<IssuerCore,"resolveProtectedRole"|"checkIssuanceProfile">&ChangeApprover {
  // One kept decision per set of pins.
  const kept={email:new RecentEndorsements(),member:new RecentEndorsements()};
  return class extends WorkerEntrypoint<Environment> {
    override fetch() {return new Response(null,{status:404});}
    // One issuer signs for both of its types, so the station's first pins answer. Nothing is kept: every change is read anew.
    async approvesStatusChange(...args:Parameters<ChangeApprover['approvesStatusChange']>) {
      try {
        return await createIssuerTrust(pinsFor(this.env,undefined),core,this.env.ROLE_STATUS,{
          commons:this.env.COMMONS_QBFT,readToken:this.env.COMMONS_RPC_TOKEN,
        }).approvesStatusChange(...args);
      }catch{return null;}
    }
    async checkIssuanceProfile(...args:Parameters<IssuerCore['checkIssuanceProfile']>) {
      try {
        const pins=pinsFor(this.env,args[0]);
        return await createIssuerTrust(pins,core,this.env.ROLE_STATUS,{
          commons:this.env.COMMONS_QBFT,readToken:this.env.COMMONS_RPC_TOKEN,recent:kept[args[0]===member?'member':'email'],
        }).checkIssuanceProfile(...args);
      }catch{return {decision:'deny' as const};}
    }
    async resolveProtectedRole(...args:Parameters<IssuerCore['resolveProtectedRole']>) {
      try {
        const held=this.env.DECISIONS;
        const forMember=args[0]===member;
        // The member type's decision has its own holder, so that neither type's kept decision displaces the other's.
        if(held)return await (held.get(held.idFromName(forMember?'member-role-v1':'email-role-v1')) as unknown as Role).resolveProtectedRole(...args);
        const pins=pinsFor(this.env,args[0]);
        return await createIssuerTrust(pins,core,this.env.ROLE_STATUS,{
          commons:this.env.COMMONS_QBFT,readToken:this.env.COMMONS_RPC_TOKEN,recent:kept[forMember?'member':'email'],
          background:work=>this.ctx.waitUntil(work),
          trace,
        }).resolveProtectedRole(...args);
      }catch{return {decision:'indeterminate' as const};}
    }
  };
}
