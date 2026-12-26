// Spec 464 §4. The naming issuer's private entrypoint. One object per
// deployment holds the in-flight holder releases in memory and nothing on
// disk: proofs and pointers are the authority's, records are the vault's.
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import type {ChallengeRef} from './challenge-release.js';
import {NameRelease} from './name-release.js';
import {nameWorker,type NameServices} from './name-worker.js';

type Env=NameServices & {RELEASES:DurableObjectNamespace<NameService>};
const unavailable=()=>Response.json({state:'unavailable'},{status:503,headers:{'cache-control':'no-store'}});
const service=(env:Env)=>env.RELEASES.get(env.RELEASES.idFromName('name-registration-v1'));

export class NameService extends DurableObject<Env> {
  private readonly releasing=new NameRelease();
  async confirmed(ref:ChallengeRef){return this.releasing.current(ref,this.env.AUTHORITY);}
  override async fetch(request:Request) {
    try { return await nameWorker(this.env,Date.now,this.releasing).fetch(request); }
    catch { return unavailable(); }
  }
}

/** Private binding for the vault and the custody broker. */
export class VerifiedRegistration extends WorkerEntrypoint<Env> {
  async current(ref:ChallengeRef){return service(this.env).confirmed(ref);}
  override async fetch(){return new Response(null,{status:404});}
}

export default class NameIssuer extends WorkerEntrypoint<Env> {
  override async fetch(request:Request) {
    try { return await service(this.env).fetch(request); }
    catch { return unavailable(); }
  }
}
