import { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { federationEmail, MailboxChallenges, type Connection, type Observation, type TemporarySql } from '../src/index.js';

const databases: DatabaseSync[] = [];
afterEach(()=>{for (const db of databases.splice(0)) db.close();});
const ref = (x: string) => x.padEnd(32,'z');
function setup() {
  const db = new DatabaseSync(':memory:');
  databases.push(db);
  const storage: TemporarySql = {
    sql:{exec:(query,...args)=>{
      const rows = db.prepare(query).all(...args);
      return { toArray:()=>rows };
    }},
    transactionSync: fn=>{
      db.exec('BEGIN IMMEDIATE');
      try { const result = fn(); db.exec('COMMIT'); return result; }
      catch (e) { db.exec('ROLLBACK'); throw e; }
    },
  };
  const start = 1_798_000_000_000;
  let at = start;
  const approved: Connection = {
    request:ref('request'), holder:ref('holder'), mailboxVersion:ref('version'),
    estate:'first', audience:'0x'+'1'.repeat(40), origin:'https://first.example', validUntil:start+3600_000,
    limits:{holder:ref('holderbucket'),destination:ref('destination'),source:ref('source')},
  };
  const sent: string[] = [];
  const vault = new Map<string,Observation>();
  const issuer = '0x'+'2'.repeat(40);
  let active = true, fail = false;
  const make = ()=>federationEmail<string>({
    issuer, challenges:new MailboxChallenges(storage), now:()=>at,
    async authorize(proof,action) {
      if (proof!==action.operation || !active || action.issuer!==issuer || action.purpose!=='email.connect') return null;
      return approved;
    },
    async sendCode(mailboxVersion,code){
      expect(mailboxVersion).toBe(approved.mailboxVersion);
      sent.push(code);
    },
    async recordOnce(observation){
      const id = observation.operationId;
      if (!vault.has(id)) vault.set(id,observation);
      else expect(observation).toEqual(vault.get(id));
      if (fail) throw Error('response lost after durable commit');
      return {receiptRef:ref('receipt'),offerRef:ref('offer')};
    },
  });
  return { ...make(),make,db,sent,approved,vault, start, issuer, advance:(ms:number)=>at+=ms,
    withdraw:()=>active=false, drop:(value:boolean)=>fail=value };
}

describe('one independent mailbox challenge',()=>{
  it('consumes exactly once across concurrent confirmations and a service restart',async()=>{
    const s = setup();
    const {challenge} = await s.send('send');
    expect(s.sent).toHaveLength(1);
    expect(s.sent[0]).toMatch(/^\d{8}$/);
    const rows = s.db.prepare('SELECT * FROM mailbox_attempt').all();
    expect(rows[0]).not.toHaveProperty('mailboxVersion');
    expect(rows[0]).not.toHaveProperty('code');
    expect(rows[0]?.check_value).toMatch(/^[a-f0-9]{64}$/);
    const restored = s.make();
    const answers = await Promise.all([s,restored].map(api=>api.confirm('confirm',challenge,s.sent[0]!)));
    expect(answers.map(a=>a.state).sort()).toEqual(['recorded','refused']);
    expect(s.vault.size).toBe(1);
    expect(s.vault.get(challenge)).toEqual({operationId:challenge,issuer:s.issuer,request:s.approved.request,
      holder:s.approved.holder,audience:s.approved.audience,mailboxVersion:s.approved.mailboxVersion,
      estate:s.approved.estate,origin:s.approved.origin,purpose:'email.connect',verifiedAt:s.start,expiresAt:s.start+300_000});
    expect(s.db.prepare('SELECT check_value FROM mailbox_attempt').get()?.check_value).toBeNull();
  });
  it('retries only the same private observation after a lost response and refuses withdrawal',async()=>{
    const s = setup();
    const {challenge} = await s.send('send');
    expect((await s.resume('resume',challenge)).state).toBe('refused');
    s.drop(true);
    expect(await s.confirm('confirm',challenge,s.sent[0]!)).toEqual({state:'pending'});
    s.advance(1000);
    s.drop(false);
    const restored = s.make();
    expect(await restored.resume('resume',challenge)).toEqual({state:'recorded',receiptRef:ref('receipt'),offerRef:ref('offer')});
    expect((await restored.confirm('confirm',challenge,s.sent[0]!)).state).toBe('refused');
    expect(s.vault.size).toBe(1);
    s.withdraw();
    expect((await restored.resume('resume',challenge)).state).toBe('refused');
  });
  it('rejects changed origin, holder, recipient, estate, mailbox version or operation',async()=>{
    const s = setup();
    const {challenge} = await s.send('send');
    for (const change of [{holder:ref('other')},{origin:'https://other.example'},{estate:'second'},
      {audience:'0x'+'3'.repeat(40)},{request:ref('other')},{mailboxVersion:ref('new')}]) {
      const original = {...s.approved};
      Object.assign(s.approved,change);
      expect((await s.confirm('confirm',challenge,s.sent[0]!)).state).toBe('refused');
      Object.assign(s.approved,original);
    }
    expect((await s.confirm('send',challenge,s.sent[0]!)).state).toBe('refused');
    expect(s.vault.size).toBe(0);
  });
  it('replaces old codes and expires by the service clock', async()=>{
    const s = setup();
    const first = await s.send('send');
    s.advance(31000);
    const second = await s.send('send');
    expect(s.sent).toHaveLength(2);
    expect((await s.confirm('confirm',first.challenge,s.sent[0]!)).state).toBe('refused');
    s.advance(300_000);
    expect((await s.confirm('confirm',second.challenge,s.sent[1]!)).state).toBe('refused');
    expect(s.db.prepare('SELECT count(*) AS n FROM mailbox_attempt').get()?.n).toBe(0);
    expect(s.vault.size).toBe(0);
  });
  it('bounds guesses and gives uniform send responses for unauthorized and throttled attempts',async()=>{
    const s = setup();
    const blocked = await s.send('untrusted');
    expect(blocked.state).toBe('accepted');
    expect(s.sent.length).toBe(0);
    const {challenge} = await s.send('send');
    for (let i=0;i<5;i++) await s.confirm('confirm',challenge,'bad');
    expect((await s.confirm('confirm',challenge,s.sent[0]!)).state).toBe('refused');
    const results = await Promise.all(Array.from({length:7},()=>s.send('send')));
    expect(results.every(r=>r.state==='accepted' && r.challenge.length===blocked.challenge.length)).toBe(true);
    expect(s.sent.length).toBe(1);
    for (let n=1;n<=6;n++) {
      s.approved.request=ref(String(n));
      await s.send('send');
    }
    expect(s.sent.length).toBe(3);
    s.advance(901_000);
    await s.send('send');
    expect(s.sent.length).toBe(4);
  });
});
