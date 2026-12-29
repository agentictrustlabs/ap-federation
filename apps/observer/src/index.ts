// Spec 465 §6.2.1. `ap-federation-observer`: the federation's independent
// reader of an estate issuer's public status.
//
//   POST /v1/observe      { issuer, sequence, commitment } → IssuerStatusReadbackV1, or 404
//   POST /v1/observation  { issuer, sequence, commitment } → IssuerPublicationWitnessV1, or 404
//
// Both answer from one kept reading per issuer for 110 seconds. Past the
// issuer's request budget the answer is 429.
//
// The same two calls are RPC methods of the default entrypoint for a service
// binding. A 404 carries no reason: an issuer that is not enrolled, a
// commitment that is not on chain, a list that does not verify and a key
// service that did not answer all look the same from outside.
//
// The Worker holds no signing key. It holds a caller token that can ask the
// key service for one kind of signature with one key.
import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { keyServiceAccount } from '@ap-federation/key-service-account';
import type { IssuerPublicationWitnessV1, IssuerStatusReadbackV1 } from '@agenticprimitives/verifiable-credentials';
import { askAgain, createChainReader, httpFinality, jsonRpc, type Finality } from './chain.js';
import { parseEnrolment, parseObserverPins, type EnrolmentRow, type ObserverPins } from './enrolment.js';
import { createKeeper, LIMITED, type Kept, type Limited } from './keeper.js';
import { observeIssuer, parseObserveInput, publicRead, witnessFor, type ObserveInput, type WitnessSigner } from './observe.js';

export interface Environment {
  /** `ObserverPins` as JSON: the observer account, its custodian and the key-service key. Public references. */
  OBSERVER: string;
  /** The enrolment table as JSON: one `EnrolmentRow` per issuer. Public references. */
  OBSERVER_ENROLMENT: string;
  // More rows, one per setting: `OBSERVER_ISSUER_<NAME>` holds one `EnrolmentRow`. One setting is at most 5 KB, so a
  // table of issuers does not fit in one. The same rules hold over all of them: an issuer enrolled twice is refused.
  WITNESSES: DurableObjectNamespace<IssuerWitness>;
  /** Optional private route to the key service. Unbound, the key service is reached at its public address. */
  AKCS?: { fetch(request: Request): Promise<Response> };
  /** Secrets and bindings named by the pins and the rows: `AKCS_TOKEN_<TENANT>`, each `rpcSecret`, each finality binding. */
  [name: string]: unknown;
}

const trace = (issuer: string, sequence: number, outcome: string) =>
  console.log(JSON.stringify({ observer: 'publication', issuer, sequence, outcome }));

/** Every row the settings hold: the table, then each issuer's own setting by name. */
export function enrolmentRows(env: Environment): unknown[] {
  const table: unknown = JSON.parse(env.OBSERVER_ENROLMENT);
  if (!Array.isArray(table)) throw Error('observer_unconfigured');
  const own = Object.keys(env).filter((name) => name.startsWith('OBSERVER_ISSUER_')).sort();
  return [...table, ...own.map((name) => JSON.parse(env[name] as string) as unknown)];
}

function configuration(env: Environment): { pins: ObserverPins; table: Map<string, EnrolmentRow> } {
  const pins = parseObserverPins(env.OBSERVER);
  return { pins, table: parseEnrolment(enrolmentRows(env), pins.observerId) };
}

function finalityOf(row: EnrolmentRow, env: Environment): Finality {
  const { finality } = row.chain;
  if ('url' in finality) return httpFinality(finality.url);
  const bound = env[finality.binding] as Finality | undefined;
  if (!bound || typeof bound.verifiedHead !== 'function') throw Error('observer_unconfigured');
  // Copy the answer out of the RPC stub before it is inspected.
  // Over the binding `null` is the service's own "no head now": asked again (chain.ts, askAgain).
  return { verifiedHead: () => askAgain(async () => { const p = await bound.verifiedHead(); return p ? { ...p } : 'later' as const; }) };
}

/** The key-service signer: `PERSONAL_SIGN_DIGEST` over the EIP-191 wrapping of the observation digest. */
export function keyServiceWitnessSigner(pins: ObserverPins, env: Environment): WitnessSigner {
  return {
    async sign(digest) {
      const name = 'AKCS_TOKEN_' + pins.akcs.tenant.toUpperCase().replace(/[^A-Z0-9]/g, '_');
      const token = env[name];
      if (typeof token !== 'string' || !token.trim()) throw Error('observer_unconfigured');
      const gateway = env.AKCS;
      const account = await keyServiceAccount({ tenant: pins.akcs.tenant, keyId: pins.akcs.keyId }, {
        token: token.trim(), ...(pins.akcs.baseUrl ? { baseUrl: pins.akcs.baseUrl } : {}),
        ...(gateway ? { fetch: ((url: RequestInfo | URL, init?: RequestInit) => gateway.fetch(new Request(url as RequestInfo, init))) as typeof fetch } : {}),
      });
      if (account.address.toLowerCase() !== pins.custodian) throw Error('observer_unconfigured');
      return account.signMessage({ message: { raw: digest } });
    },
  };
}

/** One per issuer, named by the issuer's account id. Keeps the last reading and its witness. */
export class IssuerWitness extends DurableObject<Environment> {
  #keepers = new Map<string, ReturnType<typeof createKeeper>>();
  #keeper(issuer: string) {
    let keeper = this.#keepers.get(issuer);
    if (keeper) return keeper;
    const { pins, table } = configuration(this.env);
    const row = table.get(issuer);
    if (!row) return null;
    const token = row.chain.rpcSecret ? this.env[row.chain.rpcSecret] : undefined;
    if (row.chain.rpcSecret && (typeof token !== 'string' || !token)) throw Error('observer_unconfigured');
    const now = () => Date.now();
    const view = createChainReader(row, { finality: finalityOf(row, this.env), rpc: jsonRpc(row.chain.rpc, token as string | undefined), now });
    const signer = keyServiceWitnessSigner(pins, this.env);
    keeper = createKeeper({
      now,
      read: (input) => observeIssuer(row, input, { view, read: publicRead(row.home), now }),
      sign: (readback) => witnessFor(readback, pins, signer),
      load: () => this.ctx.storage.get<Kept>('kept'),
      save: (kept) => this.ctx.storage.put('kept', kept),
      trace: (sequence, outcome) => trace(issuer, sequence, outcome),
    });
    this.#keepers.set(issuer, keeper);
    return keeper;
  }
  async observe(input: ObserveInput): Promise<IssuerStatusReadbackV1 | null | Limited> {
    try { return await this.#keeper(input.issuer)?.observe(input) ?? null; } catch { return null; }
  }
  async observation(input: ObserveInput): Promise<IssuerPublicationWitnessV1 | null | Limited> {
    try { return await this.#keeper(input.issuer)?.observation(input) ?? null; } catch { return null; }
  }
}

const nothing = (status = 404) => new Response(null, { status, headers: { 'cache-control': 'no-store' } });

/** A JSON object of at most 512 bytes, read with a cap. Anything else is null. */
async function smallJson(request: Request): Promise<unknown> {
  if (request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase() !== 'application/json' ||
      request.headers.has('content-encoding') || !request.body) return null;
  const reader = request.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let text = '', size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 512) { await reader.cancel().catch(() => undefined); return null; }
    text += decoder.decode(value, { stream: true });
  }
  return JSON.parse(text + decoder.decode());
}

export default class Observer extends WorkerEntrypoint<Environment> {
  /** The issuer's object, only for an enrolled issuer and a well-formed request. */
  #stub(value: unknown) {
    const input = parseObserveInput(value);
    if (!input) return null;
    if (!configuration(this.env).table.has(input.issuer)) { trace(input.issuer, input.sequence, 'not_enrolled'); return null; }
    const ns = this.env.WITNESSES;
    return { input, object: ns.get(ns.idFromName(input.issuer)) };
  }
  async #ask(call: 'observe' | 'observation', value: unknown): Promise<object | null | Limited> {
    try {
      const target = this.#stub(value);
      const answer = target ? await target.object[call](target.input) : null;
      return answer === LIMITED ? LIMITED : answer ? structuredClone(answer) as object : null;
    } catch { return null; }
  }
  /** The service-binding calls answer the record or null. Over budget is null here and 429 over HTTP. */
  async observe(value: unknown): Promise<IssuerStatusReadbackV1 | null> {
    const answer = await this.#ask('observe', value);
    return answer === LIMITED ? null : answer as IssuerStatusReadbackV1 | null;
  }
  async observation(value: unknown): Promise<IssuerPublicationWitnessV1 | null> {
    const answer = await this.#ask('observation', value);
    return answer === LIMITED ? null : answer as IssuerPublicationWitnessV1 | null;
  }
  override async fetch(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);
      const call = url.pathname === '/v1/observe' ? 'observe' : url.pathname === '/v1/observation' ? 'observation' : null;
      if (!call || url.search) return nothing();
      if (request.method !== 'POST') return nothing(405);
      const answer = await this.#ask(call, await smallJson(request));
      if (answer === LIMITED) return nothing(429);
      if (!answer) return nothing();
      return new Response(JSON.stringify(answer), {
        status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' },
      });
    } catch { return nothing(); }
  }
}
