// The person's agent: read who asks and for what, ask the person, sign, answer the verifier directly (spec 467 §1, §5).
import { presentCredentials } from '@agenticprimitives/verifiable-credentials';
import type { AuthorizationRequestRef } from './a2a.js';
import { REQUEST_TYP, readRequest, type AskedCredential, type CredentialRequest, type DidDocument, type RequestRefusal } from './request.js';

export interface HolderPorts {
  /** Unix seconds. */
  now(): number;
  /** Public https only, no redirects followed, bounded: the runtime's guarded fetch. */
  fetch(url: string, init: RequestInit): Promise<Response>;
  resolveDid(did: string): Promise<DidDocument>;
  /** The person's own vault: the credential of this type she holds and that is valid now, or null. */
  held(typeId: string): Promise<string | null>;
  /** Ask the person. `verifier` is the PROVED name; nothing the request says about itself is passed on. `missing` is what
   *  she does not hold: she is asked all the same, so that the verifier cannot tell "no" from "has none" by the clock. */
  consent(q: { verifier: { did: string; host: string }; asked: AskedCredential[]; missing: string[]; requestDigest: `0x${string}`; expiresAt: number }): Promise<boolean>;
  /** Her presentation key, its agent's statement, and one signature under the approval she just gave. The release judges
   *  the approval again before it signs. */
  key: { publicJwk: Record<string, unknown>; statement(audience: string): Promise<Record<string, unknown>>;
    sign(message: Uint8Array, approval: { audience: string; requestDigest: `0x${string}` }): Promise<Uint8Array> };
}
export type HolderOutcome =
  | { outcome: 'presented'; verifier: string; types: string[] }
  | { outcome: 'declined'; verifier: string }
  | { outcome: 'refused'; reason: RequestRefusal | 'request_unreachable' | 'request_expired' }
  | { outcome: 'not_accepted'; verifier: string };

const MAX_REQUEST = 16 * 1024;

export async function answerRequest(ref: AuthorizationRequestRef, holder: string, ports: HolderPorts): Promise<HolderOutcome> {
  let jwt: string;
  try {
    const r = await ports.fetch(ref.request_uri, { method: 'GET', redirect: 'manual', headers: { accept: `application/${REQUEST_TYP}` } });
    jwt = r.status === 200 ? await r.text() : '';
  } catch { jwt = ''; }
  if (!jwt || jwt.length > MAX_REQUEST) return { outcome: 'refused', reason: 'request_unreachable' };
  const read = await readRequest(jwt.trim(), { clientId: ref.client_id, now: ports.now(), resolveDid: ports.resolveDid });
  if (!read.ok) return { outcome: 'refused', reason: read.reason };
  const q = read.request;
  const found = await Promise.all(q.asked.map((a) => ports.held(a.typeId)));
  const missing = q.asked.filter((_, i) => !found[i]).map((a) => a.typeId);
  const yes = await ports.consent({ verifier: { did: q.did, host: q.host }, asked: q.asked, missing, requestDigest: q.requestDigest, expiresAt: q.expiresAt });
  if (ports.now() >= q.expiresAt) return { outcome: 'refused', reason: 'request_expired' };
  if (yes !== true || missing.length) {
    // One answer for both (OpenID4VP §8.5): the verifier does not learn which.
    await post(ports, q, { error: 'access_denied' });
    return { outcome: 'declined', verifier: q.host };
  }
  const [statement, now] = [await ports.key.statement(q.clientId), ports.now()];
  const vps = await Promise.all(q.asked.map((_, i) => presentCredentials({ holder, credentials: [found[i]!], audience: q.clientId, nonce: q.nonce, holderKey: ports.key.publicJwk,
    holderKeyStatement: statement, now, signer: { sign: (m) => ports.key.sign(m, { audience: q.clientId, requestDigest: q.requestDigest }) } })));
  const accepted = await post(ports, q, { vp_token: JSON.stringify(Object.fromEntries(q.asked.map((a, i) => [a.id, [vps[i]!]]))) });
  return accepted ? { outcome: 'presented', verifier: q.host, types: q.asked.map((a) => a.typeId) } : { outcome: 'not_accepted', verifier: q.host };
}
async function post(ports: HolderPorts, q: CredentialRequest, fields: Record<string, string>): Promise<boolean> {
  try {
    const r = await ports.fetch(q.responseUri, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...fields, state: q.state }).toString() });
    return r.status === 200;
  } catch { return false; }
}
