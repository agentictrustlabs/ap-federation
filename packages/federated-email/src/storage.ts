import type { Connection } from './index.js';

// A single SQLite-backed Durable Object owns these ephemeral counters. All
// transactional operations are synchronous. No mail, network or crypto awaits.
export interface TemporarySql {
  transactionSync<T>(callback: () => T): T;
  sql: {
    exec(query: string, ...args: (number|string)[]): { toArray(): Record<string,unknown>[] };
  };
}
const windowMs = 15 * 60_000;
const retryMs = 300_000;
export class MailboxChallenges {
  /** Why the last start or consume refused. A fixed word, never a value. Private diagnostics only. */
  refusal = '';
  constructor(private readonly db: TemporarySql) {
    db.sql.exec('CREATE TABLE IF NOT EXISTS mailbox_attempt (request TEXT PRIMARY KEY, binding TEXT NOT NULL, challenge TEXT NOT NULL, check_value TEXT, remaining INTEGER NOT NULL, started INTEGER NOT NULL, expires INTEGER NOT NULL, verified INTEGER)');
    db.sql.exec('CREATE TABLE IF NOT EXISTS mailbox_limit (bucket TEXT PRIMARY KEY, attempts INTEGER NOT NULL, expires INTEGER NOT NULL)');
    db.sql.exec('CREATE INDEX IF NOT EXISTS mailbox_expiry ON mailbox_attempt(expires)');
    db.sql.exec('CREATE INDEX IF NOT EXISTS mailbox_limit_expiry ON mailbox_limit(expires)');
  }

  prune(now: number) {
    this.db.sql.exec('DELETE FROM mailbox_attempt WHERE expires<=?',now);
    this.db.sql.exec('DELETE FROM mailbox_limit WHERE expires<=?',now);
  }

  start(c: Connection, challenge: string, binding: string, check: string, now: number, expires: number): boolean {
    return this.db.transactionSync(()=>{
      this.prune(now);
      const sql = this.db.sql;
      const old = sql.exec('SELECT verified,started FROM mailbox_attempt WHERE request=?',c.request).toArray()[0];
      this.refusal = '';
      if (old && (old.verified!==null || Number(old.started)+30_000>now)) {
        this.refusal = old.verified!==null ? 'already_verified' : 'cooldown';
        return false;
      }
      const limits: [string,number][] = [
        ['destination/'+c.limits.destination,3],['holder/'+c.limits.holder,5],['source/'+c.limits.source,20],
      ];
      for (const [bucket,max] of limits) {
        const row = sql.exec('SELECT attempts FROM mailbox_limit WHERE bucket=?',bucket).toArray()[0];
        if (row && Number(row.attempts)>=max) {
          this.refusal = 'limit_'+bucket.split('/')[0];
          return false;
        }
      }
      for (const [bucket] of limits) sql.exec(
        'INSERT INTO mailbox_limit VALUES (?,1,?) ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1',
        bucket,now+windowMs);
      sql.exec('INSERT OR REPLACE INTO mailbox_attempt VALUES (?,?,?,?,5,?,?,NULL)',c.request,binding,challenge,check,now,expires);
      return true;
    });
  }

  consume(request: string, binding: string, challenge: string, now: number, guess?: string): number | null {
    return this.db.transactionSync(()=>{
      this.prune(now);
      const sql = this.db.sql;
      const row = sql.exec('SELECT * FROM mailbox_attempt WHERE request=? AND binding=? AND challenge=? AND started<=?',
        request,binding,challenge,now).toArray()[0];
      this.refusal = '';
      if (!row) {
        const other = sql.exec('SELECT binding,challenge,started FROM mailbox_attempt WHERE request=?',request).toArray()[0];
        this.refusal = !other ? 'no_attempt' : other.challenge!==challenge ? 'other_challenge' :
          other.binding!==binding ? 'other_binding' : 'not_started';
        return null;
      }
      if (guess===undefined) {
        if (row.verified!==null && Number(row.verified)<=now) return Number(row.verified);
        this.refusal = 'not_verified';
        return null;
      }
      if (row.verified!==null || Number(row.remaining)<=0) {
        this.refusal = row.verified!==null ? 'already_verified' : 'no_guesses_left';
        return null;
      }
      if (row.check_value!==guess) {
        this.refusal = 'wrong_code';
        sql.exec('UPDATE mailbox_attempt SET remaining=remaining-1 WHERE request=?',request);
        return null;
      }
      // Burn first. A later delivery failure can resume the identical
      // observation under a fresh holder proof, never a second code use.
      sql.exec('UPDATE mailbox_attempt SET verified=?,expires=?,check_value=NULL,remaining=0 WHERE request=?',now,now+retryMs,request);
      return now;
    });
  }
}
