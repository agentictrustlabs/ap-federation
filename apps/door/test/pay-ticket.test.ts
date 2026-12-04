// The member-gated payment at the door (audit H-23 / P10-federation-2): a ticket is settled only by a transfer that carries
// ITS exact amount (a per-ticket reference in the lowest units, unique among open tickets to that treasury), FROM its declared
// payer treasury, TO the organization's treasury, in its asset, made AFTER the ticket was issued, whose transaction has
// settled no other ticket; the transaction claim, the ticket claim and the receipt commit together or not at all.
// The REAL Worker handler and the REAL ledger Durable Object (over node:sqlite) are driven; the chain is faked (JSON-RPC).
import { describe, expect, it, vi, afterEach, beforeAll, beforeEach } from 'vitest';
import { decodeFunctionData, encodeAbiParameters, recoverAddress, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { bindClientKey, ephemeralEs256Key, signHttpRequest, CLIENT_KEY_BINDING_HEADER } from '@ap-federation/personal-agent-client';
import { VALIDATOR_ABI } from '../src/account-signature';
import worker from '../src/index';
import { DoorLedgerDO } from '../src/ledger-do';
import { namespaceOf, sqliteState } from './sqlite-do';
const ORIGIN = 'https://door.ap-federation.faithnet.io';
const PAYEE = '0x41c3Cb2584aAcd3b692a90c628080F5cd6eF6BAd'.toLowerCase();   // federation.yaml doors[impact-agent].membershipPayments.payee
const ASSET = '0xae86be64faec447e58de215787e400daddd0fc89';                   // …asset
const LIST_PRICE = 5_000_000n;                                                // …amount "5", decimals 6
const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const pad = (a: string) => `0x${'0'.repeat(24)}${a.slice(2)}`;

function realLedger(opts: { failOn?: RegExp } = {}) {
  const s = sqliteState(opts);
  const obj = new DoorLedgerDO(s.state, { RECEIPT_FULL_RECORD_DAYS: '30' });
  const rows = (q: string, ...b: unknown[]) => s.db.prepare(q).all(...(b as never[])) as Array<Record<string, unknown>>;
  return { ns: namespaceOf(obj), obj, setFailOn: s.setFailOn, rows, receipts: () => rows('SELECT record FROM receipts').map((r) => JSON.parse(String(r.record)) as Record<string, unknown>) };
}
type Ledger = ReturnType<typeof realLedger>;

const PAYER = '0x2222222222222222222222222222222222222222';
const STRANGER = '0x9999999999999999999999999999999999999999';
const BOUNDARY = 'ap-federation-door:impact-agent';
const VALIDATOR = '0x0B4B34b21a4E396489344cDFEe1d15F3EDE7AE4E';
const mkEnv = (L: Ledger) => ({ UNIVERSAL_SIGNATURE_VALIDATOR: VALIDATOR, PUBLIC_ORIGIN: ORIGIN, BOUNDARY_ID: BOUNDARY, RECEIVING_ESTATE: 'impact-agent', CHAIN_ID: '34348', DOOR_SECRET: 'test-secret', FEDERATION_RPC_URL: 'https://rpc.test.invalid', LEDGER: L.ns, RECEIPT_FULL_RECORD_DAYS: '30' }) as never;

/** A chain with named transactions: each is one ERC-20 Transfer log mined at `time`. */
type Txs = Record<string, { from: string; to?: string; value: bigint; time: number; asset?: string }>;
let txs: Txs = {};
function chain(t: Txs) { txs = t; }
// The chain answers the transfers a test declares AND what the door's strict RFC 9421 check reads: the visitor's account is an
// EOA (no code) and the validator answers by ECDSA recovery.
beforeEach(() => {
  txs = {};
  vi.stubGlobal('fetch', async (_url: unknown, init?: RequestInit) => {
    const q = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
    let result: unknown = null;
    if (q.method === 'eth_getCode') result = '0x';
    else if (q.method === 'eth_call' && String((q.params[0] as { to: string }).to).toLowerCase() === VALIDATOR.toLowerCase()) {
      const [signer, hash, sig] = decodeFunctionData({ abi: VALIDATOR_ABI, data: (q.params[0] as { data: Hex }).data }).args as [string, Hex, Hex];
      let ok = false; try { ok = (await recoverAddress({ hash, signature: sig })).toLowerCase() === signer.toLowerCase(); } catch { ok = false; }
      result = encodeAbiParameters([{ type: 'bool' }], [ok]);
    } else if (q.method === 'eth_getTransactionReceipt') {
      const tx = txs[String(q.params[0])];
      if (tx) result = { transactionHash: String(q.params[0]), transactionIndex: '0x0', blockHash: `0x${'cd'.repeat(32)}`, blockNumber: '0x1', from: tx.from, to: tx.asset ?? ASSET, cumulativeGasUsed: '0x1', gasUsed: '0x1', effectiveGasPrice: '0x1', contractAddress: null, logsBloom: `0x${'00'.repeat(256)}`, status: '0x1', type: '0x2',
        logs: [{ address: tx.asset ?? ASSET, topics: [TRANSFER, pad(tx.from), pad(tx.to ?? PAYEE)], data: `0x${tx.value.toString(16).padStart(64, '0')}`, blockNumber: '0x1', blockHash: `0x${'cd'.repeat(32)}`, transactionHash: String(q.params[0]), transactionIndex: '0x0', logIndex: '0x0', removed: false }] };
    } else if (q.method === 'eth_getBlockByNumber') {
      const t = Object.values(txs)[0]!; // every test mines its transactions in the one block it declares
      result = { number: '0x1', hash: `0x${'cd'.repeat(32)}`, parentHash: `0x${'00'.repeat(32)}`, timestamp: `0x${t.time.toString(16)}`, transactions: [], difficulty: '0x0', extraData: '0x', gasLimit: '0x1', gasUsed: '0x1', logsBloom: `0x${'00'.repeat(256)}`, miner: `0x${'00'.repeat(20)}`, nonce: '0x0000000000000000', sha3Uncles: `0x${'00'.repeat(32)}`, size: '0x1', stateRoot: `0x${'00'.repeat(32)}`, receiptsRoot: `0x${'00'.repeat(32)}`, transactionsRoot: `0x${'00'.repeat(32)}`, totalDifficulty: '0x0', uncles: [], baseFeePerGas: '0x1', mixHash: `0x${'00'.repeat(32)}` };
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: q.id, result }), { status: 200, headers: { 'content-type': 'application/json' } });
  });
});

/** THE ADMITTED VISITOR, signing every call the way the real client does (strict RFC 9421 under its client-key binding). */
let visitor: { agent: string; key: Awaited<ReturnType<typeof ephemeralEs256Key>>; header: string };
beforeAll(async () => {
  const account = privateKeyToAccount(generatePrivateKey()); const key = await ephemeralEs256Key();
  const bound = await bindClientKey({ chainId: 34348, account: account.address, key, signDigest: (hash) => account.sign({ hash }), clientId: ORIGIN });
  visitor = { agent: `eip155:34348:${account.address.toLowerCase()}`, key, header: bound.header };
});
async function signedFetch(req: Request, env: never): Promise<Response> {
  const body = await req.text();
  const headers: Record<string, string> = { [CLIENT_KEY_BINDING_HEADER]: visitor.header };
  req.headers.forEach((v, k) => { headers[k] = v; });
  return worker.fetch(new Request(req.url, { method: req.method, headers: { ...headers, ...(await signHttpRequest({ method: req.method, url: req.url, headers, body }, visitor.key)) }, body: body || null }), env);
}
const now = () => Math.floor(Date.now() / 1000);
const TX1 = `0x${'ab'.repeat(32)}`; const TX2 = `0x${'cd'.repeat(32)}`;

async function admit(L: Ledger, n = 1) {
  const append = (record: unknown) => L.obj.fetch(new Request('https://ledger/append', { method: 'POST', body: JSON.stringify(record) })).then((r) => r.json() as Promise<{ receiptRef: string }>);
  const adm = await append({ kind: 'admission.decision', effect: 'ADMIT', reasonCodes: ['CREDENTIAL_PREDICATE_HELD'], boundaryId: BOUNDARY, decisionId: `dec-${n}`, actingAgentId: visitor.agent });
  await append({ kind: 'door.credential', decisionId: `dec-${n}`, issuerKeyId: 'issuer-key:sd-jwt:imbnet-membership-issuer-1' });
  return adm.receiptRef;
}
type Ticket = { reference: string; ticket: string; expiresAt: number; admissionReceipt: string; amount: string; amountUnits?: string; payer?: string; error?: string };
const ticketOf = async (env: never, receipt: string, payer: string | null = PAYER) => {
  const r = await signedFetch(new Request(`${ORIGIN}/federation/pay-ticket`, { method: 'POST', headers: { 'x-ap-admission-receipt': receipt, 'content-type': 'application/json' }, body: JSON.stringify(payer ? { payer } : {}) }), env);
  return { status: r.status, body: (await r.json()) as Ticket };
};
/** What the ticket asks to be paid, in the asset's lowest units (the list price where a door names no per-ticket amount). */
const owed = (t: Ticket) => BigInt(t.amountUnits ?? LIST_PRICE);
const settle = async (env: never, t: Ticket, txHash: string, payer: string | undefined = PAYER) => {
  const r = await signedFetch(new Request(`${ORIGIN}/federation/pay-ticket/settled`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ reference: t.reference, ticket: t.ticket, txHash, admissionReceipt: t.admissionReceipt, expiresAt: t.expiresAt, payer }) }), env);
  return { status: r.status, body: (await r.json()) as { accepted?: boolean; error?: string; payerTreasury?: string; receipt?: { receiptRef?: string } | null } };
};

afterEach(() => { vi.unstubAllGlobals(); });

describe('pay-ticket settlement is bound to the payment (audit H-23 / P10-federation-2)', () => {
  it('the legitimate flow: the payer treasury pays the ticket\'s exact amount after the ticket -> accepted once, with a receipt', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm); expect(t.status).toBe(200);
    chain({ [TX1]: { from: PAYER, value: owed(t.body), time: now() + 5 } });
    const s = await settle(env, t.body, TX1);
    expect([s.status, s.body.accepted, s.body.payerTreasury]).toEqual([200, true, undefined]);
    expect(s.body.receipt?.receiptRef).toMatch(/^rcpt-/);
    expect(L.receipts().filter((r) => r.kind === 'door.payment').length).toBe(1);
    // the door's own records never name the payer treasury beside the admission (P10-federation-12)
    expect(JSON.stringify(L.receipts()).toLowerCase()).not.toContain(PAYER.slice(2));
  });

  it('another admission naming the same payer cannot settle with my transaction: each ticket owes its own exact amount (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const victimAdm = await admit(L, 1); const attackerAdm = await admit(L, 2);
    const victim = await ticketOf(env, victimAdm); const attacker = await ticketOf(env, attackerAdm);
    expect([victim.status, attacker.status]).toEqual([200, 200]);
    chain({ [TX1]: { from: PAYER, value: owed(victim.body), time: now() + 5 } });  // the victim's treasury pays the victim's ticket
    const stolen = await settle(env, attacker.body, TX1);                         // …and the attacker front-runs with it
    expect([stolen.status, stolen.body.accepted, stolen.body.error]).toEqual([403, undefined, 'transfer_mismatch']);
    expect(owed(victim.body)).not.toBe(owed(attacker.body));
    expect((await settle(env, victim.body, TX1)).body.accepted).toBe(true);
  });

  it('a transfer of the list price, not the ticket\'s exact amount, settles nothing (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    expect(owed(t.body)).not.toBe(LIST_PRICE);
    chain({ [TX1]: { from: PAYER, value: LIST_PRICE, time: now() + 5 }, [TX2]: { from: PAYER, value: owed(t.body) + 1n, time: now() + 5 } });
    expect((await settle(env, t.body, TX1)).body.error).toBe('transfer_mismatch');
    expect((await settle(env, t.body, TX2)).body.error).toBe('transfer_mismatch');
  });

  it('one admission cannot buy a second outstanding ticket for the same purpose (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    expect((await ticketOf(env, adm)).status).toBe(200);
    const second = await ticketOf(env, adm);
    expect([second.status, second.body.error]).toEqual([409, 'ticket_outstanding']);
  });

  it('a refused settlement spends nothing: a second payment against a settled ticket is left unclaimed (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    chain({ [TX1]: { from: PAYER, value: owed(t.body), time: now() + 5 }, [TX2]: { from: PAYER, value: owed(t.body), time: now() + 5 } });
    expect((await settle(env, t.body, TX1)).body.accepted).toBe(true);
    const again = await settle(env, t.body, TX2);
    expect([again.status, again.body.error]).toEqual([409, 'ticket_already_settled']);
    expect(L.rows(`SELECT replay_id FROM replay WHERE namespace = 'pay-ticket-tx'`).map((r) => r.replay_id)).toEqual([`34348:${TX1}`]);
  });

  it('a receipt that cannot be written spends neither claim: 503, and the same settlement succeeds once the ledger writes (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    chain({ [TX1]: { from: PAYER, value: owed(t.body), time: now() + 5 } });
    L.setFailOn(/^INSERT INTO receipts/);
    const failed = await settle(env, t.body, TX1);
    expect([failed.status, failed.body.accepted]).toEqual([503, undefined]);
    expect(L.rows(`SELECT 1 FROM replay WHERE namespace IN ('pay-ticket-tx', 'pay-ticket')`).length).toBe(0);
    L.setFailOn(undefined);
    const ok = await settle(env, t.body, TX1);
    expect([ok.status, ok.body.accepted]).toEqual([200, true]);
    expect(ok.body.receipt?.receiptRef).toMatch(/^rcpt-/);
  });

  it('one transaction settles one ticket (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    chain({ [TX1]: { from: PAYER, value: owed(t.body), time: now() + 5 } });
    expect((await settle(env, t.body, TX1)).body.accepted).toBe(true);
    expect((await settle(env, t.body, TX1)).status).toBe(409);
    expect(L.receipts().filter((r) => r.kind === 'door.payment').length).toBe(1);
  });

  it('a transfer from someone other than the ticket\'s payer settles nothing and burns nothing (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    chain({ [TX1]: { from: STRANGER, value: owed(t.body), time: now() + 5 }, [TX2]: { from: PAYER, value: owed(t.body), time: now() + 5 } });
    const bad = await settle(env, t.body, TX1);
    expect([bad.status, bad.body.error]).toEqual([403, 'transfer_mismatch']);
    expect((await settle(env, t.body, TX2)).body.accepted).toBe(true); // the ticket was not spent by the refusal
  });

  it('a ticket whose payer field is swapped fails its MAC (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    chain({ [TX1]: { from: STRANGER, value: owed(t.body), time: now() + 5 } });
    expect((await settle(env, t.body, TX1, STRANGER)).body.error).toBe('ticket_invalid');
  });

  it('a transfer made before the ticket was issued settles nothing (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    chain({ [TX1]: { from: PAYER, value: owed(t.body), time: now() - 3600 } });
    const r = await settle(env, t.body, TX1);
    expect([r.status, r.body.error]).toEqual([403, 'transfer_before_ticket']);
  });

  it('a transfer to another payee settles nothing (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    chain({ [TX1]: { from: PAYER, to: STRANGER, value: owed(t.body), time: now() + 5 } });
    expect((await settle(env, t.body, TX1)).body.error).toBe('transfer_mismatch');
  });

  it('an unknown transaction does not spend the ticket; a ticket request names its payer (audit H-23)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const t = await ticketOf(env, adm);
    chain({ [TX2]: { from: PAYER, value: owed(t.body), time: now() + 5 } });
    expect((await settle(env, t.body, TX1)).body.error).toBe('transfer_not_found');
    expect((await settle(env, t.body, TX2)).body.accepted).toBe(true);
    const L2 = realLedger(); const noPayer = await ticketOf(mkEnv(L2), await admit(L2), null);
    expect([noPayer.status, noPayer.body.error]).toEqual([400, 'payer_required']);
  });
  it('a refused duplicate ticket request reserves no amount: the pool is untouched (audit H-23, round 2)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    expect((await ticketOf(env, adm)).status).toBe(200);
    for (let i = 0; i < 5; i++) expect((await ticketOf(env, adm)).body.error).toBe('ticket_outstanding');
    expect(L.rows(`SELECT 1 FROM replay WHERE namespace = 'pay-ticket-amount'`).length).toBe(1);
  });

  it('a ticket is issued while any amount is free: the last free amount is found, not missed by chance (audit H-23, round 2)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const FREE = LIST_PRICE - 4321n;
    const ins = L.obj as unknown as { sql: { exec: (q: string, ...b: unknown[]) => unknown } };
    const until = new Date(Date.now() + 86_400_000).toISOString();
    for (let d = 1n; d <= 9999n; d++) if (LIST_PRICE - d !== FREE) ins.sql.exec(`INSERT INTO replay (namespace, replay_id, digest, expires_at) VALUES (?, ?, ?, ?)`, 'pay-ticket-amount', `34348:${ASSET}:${PAYEE}:${LIST_PRICE - d}`, 'other', until);
    const t = await ticketOf(env, adm);
    expect([t.status, t.body.amountUnits]).toEqual([200, FREE.toString()]);
    const L2 = realLedger(); const env2 = mkEnv(L2); const adm2 = await admit(L2);
    for (let d = 1n; d <= 9999n; d++) (L2.obj as unknown as typeof ins).sql.exec(`INSERT INTO replay (namespace, replay_id, digest, expires_at) VALUES (?, ?, ?, ?)`, 'pay-ticket-amount', `34348:${ASSET}:${PAYEE}:${LIST_PRICE - d}`, 'other', until);
    const full = await ticketOf(env2, adm2);
    expect([full.status, full.body.error]).toEqual([503, 'ticket_amounts_exhausted']);
    // exhaustion reserves nothing either: the admission may ask again once an amount frees
    expect(L2.rows(`SELECT 1 FROM replay WHERE namespace = 'pay-ticket-issued'`).length).toBe(0);
  });

  it('a ticket issued before this door changed form still settles within its own lifetime, and not after (audit H-23, round 2)', async () => {
    const L = realLedger(); const env = mkEnv(L); const adm = await admit(L);
    const mac = async (m: string) => { const k = await crypto.subtle.importKey('raw', new TextEncoder().encode('test-secret'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return [...new Uint8Array(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(m)))].map((b) => b.toString(16).padStart(2, '0')).join(''); };
    // the form the deployed door issued: list price, no payer, no per-ticket amount
    const v1 = async (reference: string, expiresAt: number) => ({ reference, expiresAt, admissionReceipt: adm, amount: '5', ticket: await mac(`pay-ticket|${reference}|34348|${PAYEE}|${ASSET}|5|${adm}|${expiresAt}`) });
    const live = await v1('member-aaaaaaaaaaaa-12345678', now() + 840);       // issued 60 s ago, 900 s life
    chain({ [TX1]: { from: STRANGER, value: LIST_PRICE, time: now() - 30 } });
    const r = await signedFetch(new Request(`${ORIGIN}/federation/pay-ticket/settled`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...live, txHash: TX1 }) }), env);
    expect([r.status, ((await r.json()) as { accepted?: boolean }).accepted]).toEqual([200, true]);
    // the same transaction settles no second ticket, of either form
    const other = await v1('member-aaaaaaaaaaaa-87654321', now() + 840);
    const again = await signedFetch(new Request(`${ORIGIN}/federation/pay-ticket/settled`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...other, txHash: TX1 }) }), env);
    expect(again.status).toBe(409);
    // past its lifetime a ticket of the old form settles nothing, and a payment made before it was issued never did
    chain({ [TX2]: { from: STRANGER, value: LIST_PRICE, time: now() - 3000 } });
    const old = await v1('member-aaaaaaaaaaaa-11112222', now() - 10);
    const late = await signedFetch(new Request(`${ORIGIN}/federation/pay-ticket/settled`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...old, txHash: TX2 }) }), env);
    expect(late.status).toBe(403);
    const early = await v1('member-aaaaaaaaaaaa-33334444', now() + 840);
    const pre = await signedFetch(new Request(`${ORIGIN}/federation/pay-ticket/settled`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...early, txHash: TX2 }) }), env);
    expect(((await pre.json()) as { error?: string }).error).toBe('transfer_before_ticket');
  });
});
