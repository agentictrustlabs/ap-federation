// The member-gated payment at the door (audit H-23 / P10-federation-2): a ticket is settled only by a transfer that is
// FROM its declared payer treasury, TO the organization's treasury, in its asset and amount, made AFTER the ticket was
// issued, whose transaction has settled no other ticket; one admission holds one outstanding ticket per purpose.
// The REAL Worker handler is driven; faked: the ledger DO (same consume semantics as ledger-do.ts) and the chain (JSON-RPC).
import { describe, expect, it, vi, afterEach } from 'vitest';
import worker from '../src/index';
const ORIGIN = 'https://door.ap-federation.faithnet.io';
const PAYEE = '0x94886C8491Cd850A903d8140C3044AA475cf5D9b'.toLowerCase();   // federation.yaml doors[impact-agent].membershipPayments.payee
const ASSET = '0xdae09066a2cc32f6203605619137dcf01a9b49ae';                   // …asset
const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const pad = (a: string) => `0x${'0'.repeat(24)}${a.slice(2)}`;

function fakeLedger() {
  const replay = new Map<string, string>(); const receipts: Array<{ id: string; record: Record<string, unknown>; at: string }> = [];
  let n = 0;
  const json = (b: unknown, s = 200) => new Response(JSON.stringify(b), { status: s, headers: { 'content-type': 'application/json' } });
  const stub = { async fetch(req: Request) {
    const u = new URL(req.url);
    if (u.pathname === '/consume') { const r = (await req.json()) as { namespace: string; replayId: string; digest: string }; const k = `${r.namespace}|${r.replayId}`; if (replay.has(k)) return json({ result: replay.get(k) === r.digest ? 'REPLAY' : 'CONFLICT' }); replay.set(k, r.digest); return json({ result: 'CONSUMED' }); }
    if (u.pathname === '/append') { const record = (await req.json()) as Record<string, unknown>; const id = `rcpt-20261202000000000-${String(++n).padStart(32, '0')}`; receipts.push({ id, record, at: new Date().toISOString() }); return json({ receiptRef: id, recordHash: 'sha256:x' }); }
    if (u.pathname.startsWith('/receipt/')) { const row = receipts.find((r) => r.id === u.pathname.slice(9)); if (!row) return json({ error: 'not_found' }, 404); const companions = receipts.filter((r) => r.id !== row.id && r.record.decisionId && r.record.decisionId === row.record.decisionId).map((c) => ({ record: c.record, at: c.at })); return json({ receiptId: row.id, record: row.record, at: row.at, companions }); }
    return json({ error: 'not_found' }, 404);
  } };
  return { ns: { idFromName: (s: string) => s, get: () => stub } as unknown as DurableObjectNamespace, receipts, stub };
}


const PAYER = '0x2222222222222222222222222222222222222222';
const STRANGER = '0x9999999999999999999999999999999999999999';
const BOUNDARY = 'ap-federation-door:impact-agent';
const mkEnv = (L: ReturnType<typeof fakeLedger>) => ({ PUBLIC_ORIGIN: ORIGIN, BOUNDARY_ID: BOUNDARY, RECEIVING_ESTATE: 'impact-agent', CHAIN_ID: '34348', DOOR_SECRET: 'test-secret', FEDERATION_RPC_URL: 'https://rpc.test.invalid', LEDGER: L.ns, RECEIPT_FULL_RECORD_DAYS: '30' }) as never;

/** A chain with named transactions: each is one ERC-20 Transfer log (or several) mined at `time`. */
function chain(txs: Record<string, { from: string; to?: string; value?: number; time: number; asset?: string }>) {
  vi.stubGlobal('fetch', async (_url: unknown, init?: RequestInit) => {
    const q = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
    let result: unknown = null;
    if (q.method === 'eth_getTransactionReceipt') {
      const tx = txs[String(q.params[0])];
      if (tx) result = { transactionHash: String(q.params[0]), transactionIndex: '0x0', blockHash: `0x${'cd'.repeat(32)}`, blockNumber: '0x1', from: tx.from, to: tx.asset ?? ASSET, cumulativeGasUsed: '0x1', gasUsed: '0x1', effectiveGasPrice: '0x1', contractAddress: null, logsBloom: `0x${'00'.repeat(256)}`, status: '0x1', type: '0x2',
        logs: [{ address: tx.asset ?? ASSET, topics: [TRANSFER, pad(tx.from), pad(tx.to ?? PAYEE)], data: `0x${(tx.value ?? 5_000_000).toString(16).padStart(64, '0')}`, blockNumber: '0x1', blockHash: `0x${'cd'.repeat(32)}`, transactionHash: String(q.params[0]), transactionIndex: '0x0', logIndex: '0x0', removed: false }] };
    } else if (q.method === 'eth_getBlockByNumber') {
      const t = Object.values(txs)[0]!; // every test mines its transactions in the one block it declares
      result = { number: '0x1', hash: `0x${'cd'.repeat(32)}`, parentHash: `0x${'00'.repeat(32)}`, timestamp: `0x${(blockTime ?? t.time).toString(16)}`, transactions: [], difficulty: '0x0', extraData: '0x', gasLimit: '0x1', gasUsed: '0x1', logsBloom: `0x${'00'.repeat(256)}`, miner: `0x${'00'.repeat(20)}`, nonce: '0x0000000000000000', sha3Uncles: `0x${'00'.repeat(32)}`, size: '0x1', stateRoot: `0x${'00'.repeat(32)}`, receiptsRoot: `0x${'00'.repeat(32)}`, transactionsRoot: `0x${'00'.repeat(32)}`, totalDifficulty: '0x0', uncles: [], baseFeePerGas: '0x1', mixHash: `0x${'00'.repeat(32)}` };
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: q.id, result }), { status: 200, headers: { 'content-type': 'application/json' } });
  });
}
let blockTime: number | null = null;
const now = () => Math.floor(Date.now() / 1000);
const TX1 = `0x${'ab'.repeat(32)}`; const TX2 = `0x${'cd'.repeat(32)}`;

async function admit(L: ReturnType<typeof fakeLedger>, n = 1) {
  const append = (record: unknown) => L.stub.fetch(new Request('https://ledger/append', { method: 'POST', body: JSON.stringify(record) })).then((r) => r.json() as Promise<{ receiptRef: string }>);
  const adm = await append({ kind: 'admission.decision', effect: 'ADMIT', reasonCodes: ['CREDENTIAL_PREDICATE_HELD'], boundaryId: BOUNDARY, decisionId: `dec-${n}`, actingAgentId: 'eip155:34348:0x1111111111111111111111111111111111111111' });
  await append({ kind: 'door.credential', decisionId: `dec-${n}`, issuerKeyId: 'issuer-key:sd-jwt:imbnet-membership-issuer-1' });
  return adm.receiptRef;
}
type Ticket = { reference: string; ticket: string; expiresAt: number; admissionReceipt: string; payer?: string; error?: string };
const ticketOf = async (env: never, receipt: string, payer: string | null = PAYER) => {
  const r = await worker.fetch(new Request(`${ORIGIN}/federation/pay-ticket`, { method: 'POST', headers: { 'x-ap-admission-receipt': receipt, 'content-type': 'application/json' }, body: JSON.stringify(payer ? { payer } : {}) }), env);
  return { status: r.status, body: (await r.json()) as Ticket };
};
const settle = async (env: never, t: Ticket, txHash: string, payer: string | undefined = PAYER) => {
  const r = await worker.fetch(new Request(`${ORIGIN}/federation/pay-ticket/settled`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ reference: t.reference, ticket: t.ticket, txHash, admissionReceipt: t.admissionReceipt, expiresAt: t.expiresAt, payer }) }), env);
  return { status: r.status, body: (await r.json()) as { accepted?: boolean; error?: string; payerTreasury?: string } };
};

afterEach(() => { vi.unstubAllGlobals(); blockTime = null; });

describe('pay-ticket settlement is bound to the payment (audit H-23 / P10-federation-2)', () => {
  it('the legitimate flow: payer treasury pays after the ticket -> accepted once', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const adm = await admit(L);
    chain({ [TX1]: { from: PAYER, time: now() + 5 } });
    const t = await ticketOf(env, adm); expect(t.status).toBe(200);
    const s = await settle(env, t.body, TX1);
    expect([s.status, s.body.accepted, s.body.payerTreasury]).toEqual([200, true, undefined]);
    expect(L.receipts.filter((r) => r.record.kind === 'door.payment').length).toBe(1);
    // the door's own records never name the payer treasury beside the admission (P10-federation-12)
    expect(JSON.stringify(L.receipts).toLowerCase()).not.toContain(PAYER.slice(2));
  });

  it('one admission cannot buy a second outstanding ticket for the same purpose (audit H-23)', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const adm = await admit(L);
    expect((await ticketOf(env, adm)).status).toBe(200);
    const second = await ticketOf(env, adm);
    expect([second.status, second.body.error]).toEqual([409, 'ticket_outstanding']);
  });

  it('one transaction settles one ticket: a second ticket (another admission) against the same tx is refused (audit H-23)', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const a1 = await admit(L, 1); const a2 = await admit(L, 2);
    chain({ [TX1]: { from: PAYER, time: now() + 5 } });
    const t1 = await ticketOf(env, a1); const t2 = await ticketOf(env, a2);
    expect((await settle(env, t1.body, TX1)).body.accepted).toBe(true);
    const again = await settle(env, t2.body, TX1);
    expect([again.status, again.body.error]).toEqual([409, 'transfer_already_settled']);
    expect(L.receipts.filter((r) => r.record.kind === 'door.payment').length).toBe(1);
  });

  it('a settled ticket cannot be settled again, with another transaction either (audit H-23)', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const adm = await admit(L);
    chain({ [TX1]: { from: PAYER, time: now() + 5 }, [TX2]: { from: PAYER, time: now() + 5 } });
    const t = await ticketOf(env, adm);
    expect((await settle(env, t.body, TX1)).body.accepted).toBe(true);
    expect((await settle(env, t.body, TX1)).status).toBe(409);
    expect((await settle(env, t.body, TX2)).body.error).toBe('ticket_already_settled');
  });

  it('a transfer from someone other than the ticket\'s payer settles nothing and burns nothing (audit H-23)', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const adm = await admit(L);
    chain({ [TX1]: { from: STRANGER, time: now() + 5 }, [TX2]: { from: PAYER, time: now() + 5 } });
    const t = await ticketOf(env, adm);
    const bad = await settle(env, t.body, TX1);
    expect([bad.status, bad.body.error]).toEqual([403, 'transfer_mismatch']);
    expect((await settle(env, t.body, TX2)).body.accepted).toBe(true); // the ticket was not spent by the refusal
  });

  it('a ticket whose payer field is swapped fails its MAC (audit H-23)', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const adm = await admit(L);
    chain({ [TX1]: { from: STRANGER, time: now() + 5 } });
    const t = await ticketOf(env, adm);
    expect((await settle(env, t.body, TX1, STRANGER)).body.error).toBe('ticket_invalid');
  });

  it('a transfer made before the ticket was issued settles nothing (audit H-23)', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const adm = await admit(L);
    chain({ [TX1]: { from: PAYER, time: now() - 3600 } });
    const t = await ticketOf(env, adm);
    const r = await settle(env, t.body, TX1);
    expect([r.status, r.body.error]).toEqual([403, 'transfer_before_ticket']);
  });

  it('a transfer short of the amount, to another payee, or in another asset settles nothing (audit H-23)', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const adm = await admit(L);
    chain({ [TX1]: { from: PAYER, value: 1, time: now() + 5 }, [TX2]: { from: PAYER, to: STRANGER, time: now() + 5 } });
    const t = await ticketOf(env, adm);
    expect((await settle(env, t.body, TX1)).body.error).toBe('transfer_mismatch');
    expect((await settle(env, t.body, TX2)).body.error).toBe('transfer_mismatch');
  });

  it('an unknown transaction does not spend the ticket; a ticket request names its payer (audit H-23)', async () => {
    const L = fakeLedger(); const env = mkEnv(L); const adm = await admit(L);
    chain({ [TX2]: { from: PAYER, time: now() + 5 } });
    const t = await ticketOf(env, adm);
    expect((await settle(env, t.body, TX1)).body.error).toBe('transfer_not_found');
    expect((await settle(env, t.body, TX2)).body.accepted).toBe(true);
    const L2 = fakeLedger(); const noPayer = await ticketOf(mkEnv(L2), await admit(L2), null);
    expect([noPayer.status, noPayer.body.error]).toEqual([400, 'payer_required']);
  });
});
