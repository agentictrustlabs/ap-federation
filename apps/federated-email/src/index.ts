import {MailboxChallenges} from '@ap-federation/federated-email';
import {emailWorker, type Services} from './worker.js';

const unavailable = () => Response.json({state:'unavailable'}, {status:503,headers:{'Cache-Control':'no-store'}});

// Exactly one object per issuer deployment keeps all three rate limits atomic.
// It holds ephemeral challenges only. All durable credential records live in the vault.
export class EmailService {
  constructor(private readonly state:DurableObjectState, private readonly env:Services) {}
  async fetch(request:Request) {
    try {
      const {storage}=this.state;
      if (await storage.getAlarm()===null) await storage.setAlarm(Date.now()+15*60_000);
      return await emailWorker(this.env,storage).fetch(request);
    } catch {return unavailable();}
  }
  async alarm() {
    const {storage}=this.state;
    new MailboxChallenges(storage).prune(Date.now());
    // One final sweep covers challenges created just before the first alarm.
    const rows=storage.sql.exec('SELECT 1 FROM mailbox_limit UNION ALL SELECT 1 FROM mailbox_attempt LIMIT 1').toArray();
    if (rows.length) await storage.setAlarm(Date.now()+15*60_000);
  }
}

export default {
  async fetch(request:Request,env:{CHALLENGES:DurableObjectNamespace}) {
    try {
      const id=env.CHALLENGES.idFromName('email-verification-v1');
      return await env.CHALLENGES.get(id).fetch(request);
    } catch {return unavailable();}
  },
};
