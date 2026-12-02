// THE DOOR'S LEDGER — one Durable Object, two tables, both SERVING-PLANE (ADR-0055):
//
//   replay    the single-use ids of request proofs (`AtomicReplayStore.consume`): atomic because a Durable Object
//             runs one event at a time, which is the whole reason this is a DO and not KV.
//   receipts  the admission decisions, hash-chained (each row carries the previous row's hash), so a deleted or
//             reordered decision is detectable. Returned to the presenter by reference and readable by id.
//   presentations  a credential presentation a visitor POSTed ahead of her knock (spec 443 W5): an OpenAC proof bundle is
//             tens of kilobytes and Cloudflare's edge refuses a request header that size, so the door HOLDS it under
//             the reference it derives and the knock cites the reference. Minutes of life, then gone — the knock's
//             receipt keeps the digest, never the bundle. A cache, rebuildable by presenting again (ADR-0055).
//
// HONEST LIMIT, said in DEPLOYER.md too: an admission receipt is evidence about an agent and belongs in a vault —
// the receiving estate's registry agent's, and the presenter's own. This door has no vault; the ledger is the
// serving copy until F2.5 hands the receipt to the estate's registry agent. Wiping it loses the door's copy only:
// every decision also went back to the presenter in the response.
import { sha256 as sha256Sync, toBytes } from 'viem';
import { collapseRecord, fullRecordUntil, retentionDays } from './receipt-retention.js';

export interface ReplayRow { namespace: string; replayId: string; digest: string; expiresAt: string }

const enc = new TextEncoder();
async function sha256Hex(s: string): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', enc.encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** A payment settlement: both single-use claims and the receipt, written together or not at all. */
export interface SettleRow { txClaim: string; reference: string; txHash: string; expiresAt: string; record: Record<string, unknown> }

/** A ticket issue: the admission's one outstanding ticket and a free exact amount, reserved together or not at all. The amount is
 *  `base - (1 + (h + k) mod (space - 1))` for the first k whose amount no open ticket to this treasury holds. */
export interface IssueRow { outstandingId: string; outstandingExpiresAt: string; amountPrefix: string; base: string; h: string; space: string; refBase: string; reservationExpiresAt: string }

export class DoorLedgerDO {
  private sql: SqlStorage;
  private storage: DurableObjectStorage;
  private days: number;
  constructor(state: DurableObjectState, env: { RECEIPT_FULL_RECORD_DAYS?: string }) {
    this.storage = state.storage;
    this.sql = state.storage.sql;
    this.days = retentionDays(env?.RECEIPT_FULL_RECORD_DAYS);
    this.sql.exec(`CREATE TABLE IF NOT EXISTS replay (namespace TEXT NOT NULL, replay_id TEXT NOT NULL, digest TEXT NOT NULL, expires_at TEXT NOT NULL, PRIMARY KEY (namespace, replay_id));
      CREATE TABLE IF NOT EXISTS receipts (seq INTEGER PRIMARY KEY AUTOINCREMENT, receipt_id TEXT NOT NULL UNIQUE, record TEXT NOT NULL, prev_hash TEXT NOT NULL, record_hash TEXT NOT NULL, at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS presentations (ref TEXT PRIMARY KEY, body TEXT NOT NULL, expires_at TEXT NOT NULL);`);
  }

  /** Appends one receipt to the hash chain with no await between reading the chain's head and writing the row. */
  private appendSync(record: Record<string, unknown>): { receiptRef: string; recordHash: string } {
    const last = this.sql.exec<{ record_hash: string }>(`SELECT record_hash FROM receipts ORDER BY seq DESC LIMIT 1`).toArray()[0];
    const prevHash = last?.record_hash ?? 'sha256:genesis';
    const at = new Date().toISOString();
    const rnd = new Uint8Array(16); crypto.getRandomValues(rnd);
    const receiptId = `rcpt-${at.replace(/[-:.TZ]/g, '').slice(0, 17)}-${[...rnd].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
    const recordHash = `sha256:${sha256Sync(toBytes(JSON.stringify({ receiptId, prevHash, record, at }))).slice(2)}`;
    this.sql.exec(`INSERT INTO receipts (receipt_id, record, prev_hash, record_hash, at) VALUES (?, ?, ?, ?, ?)`, receiptId, JSON.stringify(record), prevHash, recordHash, at);
    return { receiptRef: receiptId, recordHash };
  }

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } });
    if (req.method === 'POST' && url.pathname === '/consume') {
      const r = (await req.json()) as ReplayRow;
      // Expired rows are the only thing ever deleted here; a spent id stays spent for its lifetime.
      this.sql.exec(`DELETE FROM replay WHERE expires_at < ?`, new Date().toISOString());
      const prior = this.sql.exec<{ digest: string }>(`SELECT digest FROM replay WHERE namespace = ? AND replay_id = ?`, r.namespace, r.replayId).toArray()[0];
      if (prior) return json({ result: prior.digest === r.digest ? 'REPLAY' : 'CONFLICT' });
      this.sql.exec(`INSERT INTO replay (namespace, replay_id, digest, expires_at) VALUES (?, ?, ?, ?)`, r.namespace, r.replayId, r.digest, r.expiresAt);
      return json({ result: 'CONSUMED' });
    }
    if (req.method === 'POST' && url.pathname === '/settle') {
      // ONE SETTLEMENT, ONE TRANSACTION (audit H-23): the transaction's claim, the ticket's claim and the payment receipt are
      // checked and written inside one synchronous storage transaction. A refusal writes nothing, so a payment refused against
      // an already-settled ticket stays unclaimed; a failure anywhere rolls all three back, so no claim is spent without its receipt.
      const r = (await req.json()) as SettleRow;
      const out = this.storage.transactionSync(() => {
        this.sql.exec(`DELETE FROM replay WHERE expires_at < ?`, new Date().toISOString());
        const taken = (ns: string, id: string) => this.sql.exec(`SELECT 1 FROM replay WHERE namespace = ? AND replay_id = ?`, ns, id).toArray().length > 0;
        if (taken('pay-ticket-tx', r.txClaim)) return { result: 'transfer_already_settled' as const };
        if (taken('pay-ticket', r.reference)) return { result: 'ticket_already_settled' as const };
        this.sql.exec(`INSERT INTO replay (namespace, replay_id, digest, expires_at) VALUES (?, ?, ?, ?)`, 'pay-ticket-tx', r.txClaim, r.reference, r.expiresAt);
        this.sql.exec(`INSERT INTO replay (namespace, replay_id, digest, expires_at) VALUES (?, ?, ?, ?)`, 'pay-ticket', r.reference, r.txHash, r.expiresAt);
        return { result: 'SETTLED' as const, ...this.appendSync(r.record) };
      });
      return json(out);
    }
    if (req.method === 'POST' && url.pathname === '/issue') {
      // ONE ISSUE, ONE TRANSACTION (audit H-23): the outstanding-ticket row and the amount's reservation are checked and written
      // together. A refused issue (an outstanding ticket, or no free amount) writes nothing, and every free amount is tried.
      const r = (await req.json()) as IssueRow;
      const out = this.storage.transactionSync(() => {
        this.sql.exec(`DELETE FROM replay WHERE expires_at < ?`, new Date().toISOString());
        if (this.sql.exec(`SELECT 1 FROM replay WHERE namespace = 'pay-ticket-issued' AND replay_id = ?`, r.outstandingId).toArray().length > 0) return { result: 'ticket_outstanding' as const };
        const held = new Set(this.sql.exec<{ replay_id: string }>(`SELECT replay_id FROM replay WHERE namespace = 'pay-ticket-amount' AND substr(replay_id, 1, ?) = ?`, r.amountPrefix.length, r.amountPrefix).toArray().map((x) => x.replay_id));
        const base = BigInt(r.base); const h = BigInt(r.h); const m = BigInt(r.space) - 1n;
        for (let k = 0n; k < m; k++) {
          const units = base - (1n + ((h + k) % m));
          if (held.has(`${r.amountPrefix}${units}`)) continue;
          const reference = `${r.refBase}-${k}`;
          this.sql.exec(`INSERT INTO replay (namespace, replay_id, digest, expires_at) VALUES (?, ?, ?, ?)`, 'pay-ticket-amount', `${r.amountPrefix}${units}`, reference, r.reservationExpiresAt);
          this.sql.exec(`INSERT INTO replay (namespace, replay_id, digest, expires_at) VALUES (?, ?, ?, ?)`, 'pay-ticket-issued', r.outstandingId, reference, r.outstandingExpiresAt);
          return { result: 'ISSUED' as const, reference, units: units.toString() };
        }
        return { result: 'ticket_amounts_exhausted' as const };
      });
      return json(out);
    }
    if (req.method === 'POST' && url.pathname === '/present') {
      const r = (await req.json()) as { ref: string; body: string; expiresAt: string };
      this.sql.exec(`DELETE FROM presentations WHERE expires_at < ?`, new Date().toISOString());
      this.sql.exec(`INSERT OR REPLACE INTO presentations (ref, body, expires_at) VALUES (?, ?, ?)`, r.ref, r.body, r.expiresAt);
      return json({ ok: true, ref: r.ref, expiresAt: r.expiresAt });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/presentation/')) {
      const ref = decodeURIComponent(url.pathname.slice('/presentation/'.length));
      const row = this.sql.exec<{ body: string; expires_at: string }>(`SELECT body, expires_at FROM presentations WHERE ref = ?`, ref).toArray()[0];
      if (!row || row.expires_at < new Date().toISOString()) return json({ error: 'not_found' }, 404);
      return json({ ref, body: row.body, expiresAt: row.expires_at });
    }
    if (req.method === 'POST' && url.pathname === '/append') {
      const record = (await req.json()) as Record<string, unknown>;
      // RETENTION, on every write: receipts past the full-record window lose their parties. The hash in the chain stays.
      const cutoff = new Date(Date.now() - this.days * 86_400_000).toISOString();
      for (const old of this.sql.exec<{ receipt_id: string; record: string }>(`SELECT receipt_id, record FROM receipts WHERE at < ? AND json_extract(record, '$.collapsed') IS NULL LIMIT 200`, cutoff).toArray()) {
        this.sql.exec(`UPDATE receipts SET record = ? WHERE receipt_id = ?`, JSON.stringify(collapseRecord(JSON.parse(old.record) as Record<string, unknown>, new Date().toISOString())), old.receipt_id);
      }
      const last = this.sql.exec<{ record_hash: string }>(`SELECT record_hash FROM receipts ORDER BY seq DESC LIMIT 1`).toArray()[0];
      const prevHash = last?.record_hash ?? 'sha256:genesis';
      const at = new Date().toISOString();
      // THE ID IS THE CAPABILITY (spec 442 §7.6, 443 W0): 128 random bits, so holding a receipt id — the presenter from the
      // knock response, the receiving origin from the forwarded header — is what reads the full record. The public list
      // carries no ids. (Older ids were 6 base36 chars after a timestamp; they stay readable and are said to be weaker.)
      const rnd = new Uint8Array(16); crypto.getRandomValues(rnd);
      const receiptId = `rcpt-${at.replace(/[-:.TZ]/g, '').slice(0, 17)}-${[...rnd].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
      const body = JSON.stringify({ receiptId, prevHash, record, at });
      const recordHash = `sha256:${await sha256Hex(body)}`;
      this.sql.exec(`INSERT INTO receipts (receipt_id, record, prev_hash, record_hash, at) VALUES (?, ?, ?, ?, ?)`, receiptId, JSON.stringify(record), prevHash, recordHash, at);
      return json({ receiptRef: receiptId, recordHash });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/receipt/')) {
      const id = url.pathname.slice('/receipt/'.length);
      const row = this.sql.exec<{ receipt_id: string; record: string; prev_hash: string; record_hash: string; at: string }>(`SELECT * FROM receipts WHERE receipt_id = ?`, id).toArray()[0];
      if (!row) return json({ error: 'not_found' }, 404);
      const record = JSON.parse(row.record) as { decisionId?: string };
      // The records written BESIDE a decision under the same decisionId (door.credential, door.signer-cross-check): the
      // holder of the receipt reads them here; the public list never did and still does not.
      const companions = record.decisionId
        ? this.sql.exec<{ record: string; record_hash: string; at: string }>(`SELECT record, record_hash, at FROM receipts WHERE receipt_id != ? AND json_extract(record, '$.decisionId') = ? ORDER BY seq ASC`, id, record.decisionId).toArray().map((c) => ({ record: JSON.parse(c.record), recordHash: c.record_hash, at: c.at }))
        : [];
      return json({ receiptId: row.receipt_id, record, prevHash: row.prev_hash, recordHash: row.record_hash, at: row.at, companions, fullRecordUntil: fullRecordUntil(row.at, this.days), collapsed: (record as { collapsed?: boolean }).collapsed === true });
    }
    if (req.method === 'GET' && url.pathname === '/receipts') {
      const rows = this.sql.exec<{ receipt_id: string; record: string; record_hash: string; at: string }>(`SELECT receipt_id, record, record_hash, at FROM receipts ORDER BY seq DESC LIMIT 50`).toArray();
      return json({ receipts: rows.map((r) => ({ receiptId: r.receipt_id, record: JSON.parse(r.record), recordHash: r.record_hash, at: r.at })) });
    }
    return json({ error: 'not_found' }, 404);
  }
}
