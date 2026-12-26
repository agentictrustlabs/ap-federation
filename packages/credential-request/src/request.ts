// The request (OpenID4VP 1.0 §5, spec 467 §2): one signed object, one DCQL entry per credential, all or none.
// The reader is strict on purpose. A field it does not know could ask the person for something they are not shown, so an
// unknown field refuses the request rather than being skipped.
import { jcsCanonicalize } from '@agenticprimitives/types';
import { decodeProtectedHeader, importJWK, jwtVerify } from 'jose';

export const REQUEST_TYP = 'oauth-authz-req+jwt';
/** `aud` of a signed request when the wallet has no published metadata (OpenID4VP §5.8). */
export const WALLET_AUDIENCE = 'https://self-issued.me/v2';
/** Our VC 2.0 credentials. OpenID4VP 1.0 defines no identifier for them (spec 467 §2). */
export const FORMAT = 'vc+jwt';
/** Long enough for a person to be asked. The presentation itself is signed after they answer, and lives 5 minutes. */
export const REQUEST_SECONDS = 600;
const MAX_ASKED = 8;
const ID = /^[A-Za-z0-9_-]{1,64}$/, RANDOM = /^[A-Za-z0-9_-]{43}$/;
const DID_WEB = /^did:web:((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9])((?::[A-Za-z0-9._-]+)*)$/;

export interface AskedCredential { id: string; /** The credential type's own IRI. */ typeId: string }
export interface CredentialRequest {
  /** The verifier, proved by its signature. */
  did: string; host: string;
  /** `decentralized_identifier:<did>`: the audience of every presentation. */
  clientId: string;
  asked: AskedCredential[];
  nonce: string; state: string; responseUri: string; expiresAt: number;
  /** What the person approves: this verifier, exactly these types, this one request ({@link requestDigestOf}). */
  requestDigest: `0x${string}`;
}
export interface SignPort { sign(message: Uint8Array): Promise<Uint8Array> }
export interface DidDocument { id?: unknown; verificationMethod?: unknown }

export const b64url = (v: Uint8Array | string) => Buffer.from(v as Uint8Array).toString('base64url');
export const randomToken = () => b64url(crypto.getRandomValues(new Uint8Array(32)));
export const didWebHost = (did: string): string | null => DID_WEB.exec(did)?.[1] ?? null;
const exact = (v: unknown, keys: string): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).sort().join(' ') === keys;
const URN = /^urn:[a-z0-9][a-z0-9-]{0,31}:[A-Za-z0-9()+,\-.:=@;$_!*'%/?#]+$/;
const typeIri = (v: unknown): v is string => { try { return typeof v === 'string' && v.length <= 512 && !/\s/.test(v) && (URN.test(v) || new URL(v).protocol === 'https:'); } catch { return false; } };

const sha256 = async (v: unknown): Promise<`0x${string}`> =>
  `0x${Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(jcsCanonicalize(v as never)))).toString('hex')}`;
/** THIS request: who asks, for exactly what, under which fresh value, answered where. An approval of it covers no other. */
export const requestDigestOf = (r: Pick<CredentialRequest, 'clientId' | 'asked' | 'nonce' | 'responseUri'>): Promise<`0x${string}`> =>
  sha256({ type: 'CredentialRequestV1', clientId: r.clientId, nonce: r.nonce, responseUri: r.responseUri,
    asked: [...r.asked].sort((a, b) => (a.id < b.id ? -1 : 1)).map(({ id, typeId }) => ({ id, typeId })) });
/** The credentials an approval covers, by query id: these documents and no later ones. */
export async function credentialSetOf(credentials: Readonly<Record<string, string>>): Promise<string> {
  return 'credential-set:' + (await sha256({ type: 'CredentialSetV1', credentials: { ...credentials } })).slice(2);
}
const dcql = (asked: readonly AskedCredential[]) => ({ credentials: asked.map(({ id, typeId }) => ({ id, format: FORMAT, meta: { type_values: [[typeId]] } })) });
function askedOf(q: unknown): AskedCredential[] | null {
  if (!exact(q, 'credentials') || !Array.isArray(q.credentials) || q.credentials.length === 0 || q.credentials.length > MAX_ASKED) return null;
  const out: AskedCredential[] = [];
  for (const c of q.credentials) {
    if (!exact(c, 'format id meta') || c.format !== FORMAT || typeof c.id !== 'string' || !ID.test(c.id) || !exact(c.meta, 'type_values')) return null;
    const t = c.meta.type_values;
    if (!Array.isArray(t) || t.length !== 1 || !Array.isArray(t[0]) || t[0].length !== 1 || !typeIri(t[0][0])) return null;
    out.push({ id: c.id, typeId: t[0][0] });
  }
  // Two entries for one id, or for one type, could not be answered by different credentials.
  return new Set(out.map((a) => a.id)).size === out.length && new Set(out.map((a) => a.typeId)).size === out.length ? out : null;
}

export async function signRequest(i: { did: string; keyId: string; signer: SignPort; asked: readonly AskedCredential[]; responseUri: string; now: number; nonce: string; state: string }): Promise<string> {
  const host = didWebHost(i.did);
  if (!host || new URL(i.responseUri).origin !== `https://${host}`) throw new TypeError('A verifier answers at its own did:web host');
  if (!askedOf(dcql(i.asked)) || !RANDOM.test(i.nonce) || !RANDOM.test(i.state)) throw new TypeError('A request asks for distinct credential types under fresh values');
  const clientId = `decentralized_identifier:${i.did}`;
  const header = { alg: 'ES256', typ: REQUEST_TYP, kid: `${i.did}#${i.keyId}` };
  const payload = { iss: clientId, aud: WALLET_AUDIENCE, client_id: clientId, response_type: 'vp_token', response_mode: 'direct_post', response_uri: i.responseUri,
    nonce: i.nonce, state: i.state, iat: i.now, exp: i.now + REQUEST_SECONDS, dcql_query: dcql(i.asked), client_metadata: { vp_formats_supported: { [FORMAT]: { alg_values: ['ES256'] } } } };
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  return `${input}.${b64url(await i.signer.sign(new TextEncoder().encode(input)))}`;
}

export type RequestRefusal = 'request_malformed' | 'verifier_unknown' | 'request_not_signed_by_verifier' | 'request_unsupported';
/** Verify and read a request. `clientId` is who the A2A message said is asking: the signed object must be theirs. */
export async function readRequest(jwt: string, o: { clientId: string; now: number; resolveDid(did: string): Promise<DidDocument> }):
  Promise<{ ok: true; request: CredentialRequest } | { ok: false; reason: RequestRefusal }> {
  const no = (reason: RequestRefusal) => ({ ok: false as const, reason });
  const did = o.clientId.startsWith('decentralized_identifier:') ? o.clientId.slice('decentralized_identifier:'.length) : '';
  const host = didWebHost(did);
  if (!host) return no('verifier_unknown');
  let kid: unknown;
  try { kid = decodeProtectedHeader(jwt).kid; } catch { return no('request_malformed'); }
  if (typeof kid !== 'string' || !kid.startsWith(did + '#')) return no('request_not_signed_by_verifier');
  let doc: DidDocument;
  try { doc = await o.resolveDid(did); } catch { return no('verifier_unknown'); }
  const methods = doc?.id === did && Array.isArray(doc.verificationMethod) ? doc.verificationMethod.filter((m) => m?.id === kid && m?.controller === did && m?.publicKeyJwk) : [];
  if (methods.length !== 1) return no('request_not_signed_by_verifier');
  let p: Record<string, unknown>;
  try {
    const { kty, crv, x, y } = methods[0].publicKeyJwk;
    p = (await jwtVerify(jwt, await importJWK({ kty, crv, x, y }, 'ES256'), { algorithms: ['ES256'], typ: REQUEST_TYP, audience: WALLET_AUDIENCE, issuer: o.clientId,
      requiredClaims: ['iat', 'exp'], maxTokenAge: REQUEST_SECONDS, clockTolerance: 30, currentDate: new Date(o.now * 1000) })).payload;
  } catch { return no('request_not_signed_by_verifier'); }
  const asked = askedOf(p.dcql_query);
  let sameHost = false;
  try { const u = new URL(String(p.response_uri)); sameHost = u.origin === `https://${host}` && !u.username && !u.hash; } catch { /* refused below */ }
  if (!exact(p, 'aud client_id client_metadata dcql_query exp iat iss nonce response_mode response_type response_uri state') || p.client_id !== o.clientId ||
      p.response_type !== 'vp_token' || p.response_mode !== 'direct_post' || !sameHost || !asked || typeof p.nonce !== 'string' || !RANDOM.test(p.nonce) ||
      typeof p.state !== 'string' || !RANDOM.test(p.state)) return no('request_unsupported');
  return { ok: true, request: { did, host, clientId: o.clientId, asked, nonce: p.nonce, state: p.state, responseUri: String(p.response_uri), expiresAt: Number(p.exp),
    requestDigest: await requestDigestOf({ clientId: o.clientId, asked, nonce: p.nonce, responseUri: String(p.response_uri) }) } };
}
