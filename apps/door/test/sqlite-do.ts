// A Durable Object's SQL storage over node:sqlite, so tests drive the REAL ledger class (its statements, its transactions)
// rather than a re-implementation of it. `failOn` makes a matching statement throw, to prove a write is all-or-nothing.
import { DatabaseSync } from 'node:sqlite';

export function sqliteState(opts: { failOn?: RegExp } = {}) {
  const db = new DatabaseSync(':memory:');
  const sql = {
    exec(query: string, ...binds: unknown[]) {
      if (opts.failOn?.test(query)) throw new Error(`injected failure: ${query.slice(0, 40)}`);
      const rows = binds.length === 0 && query.split(';').filter((s) => s.trim()).length > 1
        ? (db.exec(query), [])
        : (db.prepare(query).all(...(binds as never[])) as unknown[]).map((r) => ({ ...(r as object) }));
      return { toArray: () => rows, one: () => rows[0] };
    },
  };
  const storage = {
    sql,
    transactionSync<T>(fn: () => T): T {
      db.exec('BEGIN');
      try { const r = fn(); db.exec('COMMIT'); return r; } catch (e) { db.exec('ROLLBACK'); throw e; }
    },
  };
  return { state: { storage } as unknown as DurableObjectState, db, setFailOn: (re?: RegExp) => { opts.failOn = re; } };
}

/** A namespace whose every id is the one object `obj` (each test's world has one ledger). */
export function namespaceOf(obj: { fetch(req: Request): Promise<Response> }) {
  const stub = { fetch: (input: string | Request, init?: RequestInit) => obj.fetch(typeof input === 'string' ? new Request(input, init) : input) };
  return { idFromName: (n: string) => ({ toString: () => n }), get: () => stub } as unknown as DurableObjectNamespace;
}
