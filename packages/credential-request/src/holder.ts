// The person's agent: read who asks and for what, ask the person, sign, answer the verifier directly (spec 467 §1, §5).
// A person answers minutes later, in another request to another process, so each step stands alone.
import { presentCredentials } from '@agenticprimitives/verifiable-credentials';
import type { AuthorizationRequestRef } from './a2a.js';
import { REQUEST_TYP, credentialSetOf, readRequest, requestDigestOf, type CredentialRequest, type DidDocument, type RequestRefusal } from './request.js';

export interface FetchPort {
  /** Public https only, no redirects followed, bounded: the runtime's guarded fetch. */
  fetch(url: string, init: RequestInit): Promise<Response>;
}
export interface ReadPorts extends FetchPort { /** Unix seconds. */ now(): number; resolveDid(did: string): Promise<DidDocument> }
export type ReadOutcome = { ok: true; request: CredentialRequest } | { ok: false; reason: RequestRefusal | 'request_unreachable' };
const MAX_REQUEST = 16 * 1024;

/** 1. Fetch the signed request from the verifier it names and check that this verifier signed it. */
export async function openRequest(ref: AuthorizationRequestRef, ports: ReadPorts): Promise<ReadOutcome> {
  let jwt: string;
  try {
    const r = await ports.fetch(ref.request_uri, { method: 'GET', redirect: 'manual', headers: { accept: `application/${REQUEST_TYP}` } });
    jwt = r.status === 200 ? await r.text() : '';
  } catch { jwt = ''; }
  if (!jwt || jwt.length > MAX_REQUEST) return { ok: false, reason: 'request_unreachable' };
  return readRequest(jwt.trim(), { clientId: ref.client_id, now: ports.now(), resolveDid: ports.resolveDid });
}

export interface SigningOrder {
  holder: string;
  request: Pick<CredentialRequest, 'clientId' | 'asked' | 'nonce' | 'responseUri'>;
  /** One held `vc+jwt` per query id. */
  credentials: Readonly<Record<string, string>>;
  holderKeyStatement: Record<string, unknown>;
}
export interface HolderKeyPort {
  publicJwk: Record<string, unknown>;
  /** One signature under the person's approval, which names all three. */
  sign(message: Uint8Array, approval: { audience: string; requestDigest: `0x${string}`; credentialSet: string }): Promise<Uint8Array>;
}
/** 3. One presentation per credential asked for: the whole answer, or a throw. Runs beside the key, so whoever asks for a
 *  signature never chooses the bytes that are signed. */
export async function signPresentations(o: SigningOrder, key: HolderKeyPort, now: number): Promise<Record<string, string>> {
  const ids = o.request.asked.map((a) => a.id);
  if (Object.keys(o.credentials).sort().join(' ') !== [...ids].sort().join(' ')) throw new TypeError('One credential for each one asked for');
  const approval = { audience: o.request.clientId, requestDigest: await requestDigestOf(o.request), credentialSet: await credentialSetOf(o.credentials) };
  const vps = await Promise.all(ids.map((id) => presentCredentials({ holder: o.holder, credentials: [o.credentials[id]!], audience: o.request.clientId, nonce: o.request.nonce,
    holderKey: key.publicJwk, holderKeyStatement: o.holderKeyStatement, now, signer: { sign: (m) => key.sign(m, approval) } })));
  return Object.fromEntries(ids.map((id, i) => [id, vps[i]!]));
}

/** 4a. Send the answer to the verifier. True when it was accepted. */
export const sendPresentations = (r: CredentialRequest, presentations: Readonly<Record<string, string>>, ports: FetchPort) =>
  post(ports, r, { vp_token: JSON.stringify(Object.fromEntries(Object.entries(presentations).map(([id, vp]) => [id, [vp]]))) });
/** 4b. She said no, or lacks one: the same words for both (OpenID4VP §8.5). */
export const sendDeclined = (r: CredentialRequest, ports: FetchPort) => post(ports, r, { error: 'access_denied' });

export interface HolderPorts extends ReadPorts {
  /** The person's own vault: the credential of this type she holds and that is valid now, or null. */
  held(typeId: string): Promise<string | null>;
  /** Ask the person. `verifier` is the PROVED name; nothing the request says about itself is passed on. `missing` is what
   *  she does not hold: she is asked all the same, so that the verifier cannot tell "no" from "has none" by the clock. */
  consent(q: { request: CredentialRequest; missing: string[] }): Promise<boolean>;
  key: HolderKeyPort & { statement(): Promise<Record<string, unknown>> };
}
export type HolderOutcome =
  | { outcome: 'presented'; verifier: string; types: string[] }
  | { outcome: 'declined'; verifier: string }
  | { outcome: 'refused'; reason: RequestRefusal | 'request_unreachable' | 'request_expired' }
  | { outcome: 'not_accepted'; verifier: string };

/** Every step in one process, for a holder whose person answers while it waits. */
export async function answerRequest(ref: AuthorizationRequestRef, holder: string, ports: HolderPorts): Promise<HolderOutcome> {
  const read = await openRequest(ref, ports);
  if (!read.ok) return { outcome: 'refused', reason: read.reason };
  const q = read.request;
  const found = await Promise.all(q.asked.map((a) => ports.held(a.typeId)));
  const missing = q.asked.filter((_, i) => !found[i]).map((a) => a.typeId);
  const yes = await ports.consent({ request: q, missing });
  if (ports.now() >= q.expiresAt) return { outcome: 'refused', reason: 'request_expired' };
  if (yes !== true || missing.length) {
    await sendDeclined(q, ports);
    return { outcome: 'declined', verifier: q.host };
  }
  const presentations = await signPresentations({ holder, request: q, credentials: Object.fromEntries(q.asked.map((a, i) => [a.id, found[i]!])),
    holderKeyStatement: await ports.key.statement() }, ports.key, ports.now());
  return await sendPresentations(q, presentations, ports) ? { outcome: 'presented', verifier: q.host, types: q.asked.map((a) => a.typeId) } : { outcome: 'not_accepted', verifier: q.host };
}
async function post(ports: FetchPort, q: CredentialRequest, fields: Record<string, string>): Promise<boolean> {
  try {
    const r = await ports.fetch(q.responseUri, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...fields, state: q.state }).toString() });
    return r.status === 200;
  } catch { return false; }
}
