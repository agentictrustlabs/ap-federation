import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {createEmailAuthority,type HolderRelease} from './authority.js';
import type {Services} from './worker.js';

interface Env {
  HOLDER_APPROVAL:string;
  HOLDER_RELEASE:HolderRelease;
  PROOFS:DurableObjectNamespace<ProofLedger>;
}
type Port=Services['AUTHORITY'];

export class ProofLedger extends DurableObject<Env> {
  private port() {
    return createEmailAuthority(JSON.parse(this.env.HOLDER_APPROVAL),this.env.HOLDER_RELEASE,this.ctx.storage);
  }
  async redeem(...args:Parameters<Port['redeem']>) {
    const port=this.port();
    if(await this.ctx.storage.getAlarm()===null) await this.ctx.storage.setAlarm(Date.now()+60_000);
    return port.redeem(...args);
  }
  async current(...args:Parameters<Port['current']>) {return this.port().current(...args);}
  async confirmedUntil(...args:Parameters<Port['current']>) {return this.port().confirmedUntil!(...args);}
  async mailbox(...args:Parameters<Port['mailbox']>) {return this.port().mailbox(...args);}
  override async alarm() {
    const {storage}=this.ctx;
    storage.sql.exec('DELETE FROM email_proof WHERE expires<=?',Date.now());
    if(storage.sql.exec('SELECT 1 FROM email_proof LIMIT 1').toArray().length)
      await storage.setAlarm(Date.now()+60_000);
  }
}

export default class ConnectAuthority extends WorkerEntrypoint<Env> {
  private ledger() {return this.env.PROOFS.get(this.env.PROOFS.idFromName('holder-proof-v1'));}
  async redeem(...args:Parameters<Port['redeem']>) {return this.ledger().redeem(...args);}
  async current(...args:Parameters<Port['current']>) {return this.ledger().current(...args);}
  async confirmedUntil(...args:Parameters<Port['current']>) {return this.ledger().confirmedUntil!(...args);}
  async mailbox(...args:Parameters<Port['mailbox']>) {return this.ledger().mailbox(...args);}
  override async fetch() {return new Response(null,{status:404,headers:{'Cache-Control':'no-store'}});}
}
