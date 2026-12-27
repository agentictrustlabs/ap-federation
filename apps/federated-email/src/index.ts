import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {ChallengeRelease,type ChallengeRef} from './challenge-release.js';
import {MailboxChallenges} from '@ap-federation/federated-email';
import {emailWorker, type Services} from './worker.js';

import {unavailable} from './front.js';
export {default} from './front.js';

// Exactly one object per issuer deployment keeps all three rate limits atomic.
// It holds ephemeral challenges only. All durable credential records live in the vault.
export class EmailService extends DurableObject<Services> {
  private readonly releasing=new ChallengeRelease();
  async confirmed(ref:ChallengeRef){return this.releasing.current(ref,this.env.AUTHORITY);}
  override async fetch(request:Request) {
    try {
      const {storage}=this.ctx;
      if (await storage.getAlarm()===null) await storage.setAlarm(Date.now()+15*60_000);
      return await emailWorker(this.env,storage,Date.now,this.releasing,work=>this.ctx.waitUntil(work)).fetch(request);
    } catch {return unavailable();}
  }
  override async alarm() {
    const {storage}=this.ctx;
    new MailboxChallenges(storage).prune(Date.now());
    // One final sweep covers challenges created just before the first alarm.
    const rows=storage.sql.exec('SELECT 1 FROM mailbox_limit UNION ALL SELECT 1 FROM mailbox_attempt LIMIT 1').toArray();
    if (rows.length) await storage.setAlarm(Date.now()+15*60_000);
  }
}

export class VerifiedChallenge extends WorkerEntrypoint<{CHALLENGES:DurableObjectNamespace<EmailService>}> {
  async current(ref:ChallengeRef){
    const ns=this.env.CHALLENGES;
    return ns.get(ns.idFromName('email-verification-v1')).confirmed(ref);
  }
  override async fetch(){return new Response(null,{status:404});}
}
