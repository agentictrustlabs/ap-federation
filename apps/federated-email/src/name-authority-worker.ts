// Spec 464 §4. The naming station's proof ledger and enrolment pointers: one
// Durable Object per deployment. Pointers are public chain coordinates; a wipe
// is a re-enrolment, not a loss.
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {createNameAuthority,type MemberApproval,type NameHolderRelease} from './name-authority.js';
import type {NameServices} from './name-worker.js';

interface Env {
  HOLDER_APPROVAL:string;
  HOLDER_RELEASE:NameHolderRelease;
  /** Spec 465 §4. The digest of the member profile. Absent, no member proof is verified. */
  MEMBER_PROFILE_DIGEST?:string;
  PROOFS:DurableObjectNamespace<NameLedger>;
}
type Port=NameServices['AUTHORITY'];

export class NameLedger extends DurableObject<Env> {
  #port() {
    const digest=this.env.MEMBER_PROFILE_DIGEST;
    const member:MemberApproval|undefined=digest===undefined?undefined:{profileDigest:digest};
    return createNameAuthority(JSON.parse(this.env.HOLDER_APPROVAL),this.env.HOLDER_RELEASE,this.ctx.storage,Date.now,member);
  }
  async #swept<T>(run:()=>Promise<T>) {
    if(await this.ctx.storage.getAlarm()===null) await this.ctx.storage.setAlarm(Date.now()+60_000);
    return run();
  }
  async enrol(...args:Parameters<Port['enrol']>) {return this.#swept(()=>this.#port().enrol(...args));}
  async redeem(...args:Parameters<Port['redeem']>) {return this.#swept(()=>this.#port().redeem(...args));}
  async settled(...args:Parameters<Port['settled']>) {return this.#port().settled(...args);}
  async current(...args:Parameters<Port['current']>) {return this.#port().current(...args);}
  async confirmedUntil(...args:Parameters<Port['confirmedUntil']>) {return this.#port().confirmedUntil(...args);}
  async attested(...args:Parameters<Port['attested']>) {return this.#port().attested(...args);}
  override async alarm() {
    const {storage}=this.ctx;
    storage.sql.exec('DELETE FROM name_proof WHERE expires<=?',Date.now());
    storage.sql.exec('CREATE TABLE IF NOT EXISTS member_proof (nonce TEXT PRIMARY KEY, request TEXT NOT NULL, operation TEXT NOT NULL, record TEXT NOT NULL, expires INTEGER NOT NULL)');
    storage.sql.exec('DELETE FROM member_proof WHERE expires<=?',Date.now());
    if(storage.sql.exec('SELECT 1 FROM name_proof LIMIT 1').toArray().length)
      await storage.setAlarm(Date.now()+60_000);
  }
}

export default class NameAuthority extends WorkerEntrypoint<Env> {
  #ledger() {return this.env.PROOFS.get(this.env.PROOFS.idFromName('name-proof-v1'));}
  async enrol(...args:Parameters<Port['enrol']>) {return this.#ledger().enrol(...args);}
  async settled(...args:Parameters<Port['settled']>) {return this.#ledger().settled(...args);}
  async redeem(...args:Parameters<Port['redeem']>) {return this.#ledger().redeem(...args);}
  async current(...args:Parameters<Port['current']>) {return this.#ledger().current(...args);}
  async confirmedUntil(...args:Parameters<Port['confirmedUntil']>) {return this.#ledger().confirmedUntil(...args);}
  /** Read by the issuer vault, directly (spec 465 §4). */
  async attested(...args:Parameters<Port['attested']>) {return this.#ledger().attested(...args);}
  override async fetch() {return new Response(null,{status:404,headers:{'Cache-Control':'no-store'}});}
}
