// What this app believes, and why (spec 467 §3). An issuer is trusted because it is named in this app's own settings, for
// one credential type; its key comes from its did:web document; its status lists from its own host. The person's key is
// believed because the person's account says so on chain, now.
import { verifySignedClientKeyBinding, type Erc1271Verifier, type SignedClientKeyBindingV1 } from '@agenticprimitives/agent-profile';
import { parseIssuerDidWeb, verifyVcJwt, type VcJwtIssuerFacet, type VerifyPresentationOptions } from '@agenticprimitives/verifiable-credentials';
import { didWebHost, type TypedCheck } from '@ap-federation/credential-request';

export interface Trusted { id: string; label: string; typeId: string; kind: 'open-badge' | 'held'; issuer: string; keyId: string }
export interface CheckConfig {
  host: string; appName: string;
  /** `rpcUrl` is left out when names are on the home chain: the app's own reader of that chain is used. */
  names: { rpcUrl?: string; chainId: number; registry: string; universalResolver: string };
  home: { name: string; origin: string; agents: string; chainId: number; delegationManager: `0x${string}`; universalSignatureValidator: `0x${string}` };
  trusts: Trusted[];
}
export const holderDid = (chainId: number, agent: string) => `did:pkh:eip155:${chainId}:${agent.toLowerCase()}`;
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {});

const LIMIT = 256 * 1024;
/** The body of a public https document at the host expected, not redirected, bounded. */
export async function readPublic(f: typeof fetch, url: string, host: string): Promise<string> {
  const u = new URL(url);
  if (u.protocol !== 'https:' || u.host !== host || u.username) throw Error('not_the_issuers_own_host');
  const r = await f(url, { redirect: 'manual', signal: AbortSignal.timeout(8_000) });
  const body = r.status === 200 ? await r.text() : '';
  if (!body || body.length > LIMIT) throw Error('unreadable');
  return body;
}

async function issuerKey(f: typeof fetch, t: Trusted): Promise<VcJwtIssuerFacet> {
  const host = didWebHost(t.issuer), at = parseIssuerDidWeb(t.issuer);
  if (!host || !at) throw Error('issuer_unknown');
  const doc = JSON.parse(await readPublic(f, `https://${host}/${t.issuer.split(':').slice(3).join('/')}/did.json`, host)) as Record<string, unknown>;
  const kid = `${t.issuer}#${t.keyId}`, methods = (Array.isArray(doc.verificationMethod) ? doc.verificationMethod : []).map(obj).filter((m) => m.id === kid && m.controller === t.issuer);
  // Listed is not enough: the issuer must say that this key makes its assertions.
  if (doc.id !== t.issuer || methods.length !== 1 || !Array.isArray(doc.assertionMethod) || !doc.assertionMethod.includes(kid)) throw Error('issuer_key_not_published');
  return { subjectAgent: at.address, keyId: t.keyId, suite: 'es256-vc-jose', publicKeyJwk: methods[0]!.publicKeyJwk as VcJwtIssuerFacet['publicKeyJwk'],
    credentialTypes: [t.kind === 'open-badge' ? 'OpenBadgeCredential' : t.typeId] };
}

/** Whose credential it is, and of which type: read from the signed document, only after it verified. */
export function aboutWhom(vc: Record<string, unknown>, t: Trusted, chainId: number): string | null {
  const types = Array.isArray(vc.type) ? vc.type : [];
  if (types.length !== 2 || types[0] !== 'VerifiableCredential') return null;
  if (t.kind === 'open-badge') {
    const s = obj(vc.credentialSubject);
    return types[1] === 'OpenBadgeCredential' && obj(s.achievement).id === t.typeId && typeof s.id === 'string' && vc.sub === s.id ? s.id : null;
  }
  const m = typeof vc.holder === 'string' ? /^eip155:(\d+):(0x[0-9a-f]{40})$/.exec(vc.holder) : null;
  return types[1] === t.typeId && m && Number(m[1]) === chainId ? holderDid(chainId, m[2]!) : null;
}

export function credentialCheck(c: Pick<CheckConfig, 'trusts' | 'home'>, f: typeof fetch, nowMs: () => number): (jwt: string) => Promise<TypedCheck> {
  return async (jwt) => {
    let named: Record<string, unknown>;
    try { named = JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString()) as Record<string, unknown>; } catch { return { valid: false, reason: 'credential_unreadable' }; }
    // Only to choose which trusted issuer to check it against. Nothing here is believed yet.
    const by = typeof named.issuer === 'string' ? named.issuer : obj(named.issuer).id;
    // One issuer may be trusted for several types, so the document's own type chooses among its rows.
    const type = Array.isArray(named.type) ? named.type[1] : undefined;
    const t = c.trusts.find((x) => x.issuer === by && (x.kind === 'open-badge' ? type === 'OpenBadgeCredential' : type === x.typeId))
      ?? c.trusts.find((x) => x.issuer === by);
    if (!t) return { valid: false, reason: 'issuer_not_trusted' };
    const r = await verifyVcJwt(jwt, { expectedIssuerDid: t.issuer, nowMs: nowMs(), resolveFacet: async () => ({ ok: true, facet: await issuerKey(f, t) }),
      fetchStatusList: (url) => readPublic(f, url, didWebHost(t.issuer)!) });
    if (!r.valid) return { valid: false, reason: r.reason };
    if (!r.statusChecked) return { valid: false, reason: 'status_not_checked' };
    const holder = aboutWhom(r.credential, t, c.home.chainId);
    return holder ? { valid: true, credential: r.credential, credentialDigest: r.credentialDigest, typeId: t.typeId, holder } : { valid: false, reason: 'credential_type_unexpected' };
  };
}

export interface AccountReads extends Erc1271Verifier { custodyEpoch(account: `0x${string}`): Promise<number | null> }
/** The key that signed the presentation is one this person's account appointed to present for them, under the controllers it
 *  has now. A key from before a recovery does not pass. */
export function holderKeyCheck(home: CheckConfig['home'], classifiedReads: AccountReads, now: () => number): VerifyPresentationOptions['verifyHolderKey'] {
  return async ({ holder, jwkThumbprint, statement }) => {
    const s = statement as unknown as SignedClientKeyBindingV1;
    if (s?.chainId !== home.chainId || typeof s.verifyingContract !== 'string' || holderDid(home.chainId, s.verifyingContract) !== holder || s.binding?.clientId !== home.origin) return false;
    const epoch = await classifiedReads.custodyEpoch(s.verifyingContract as `0x${string}`);
    if (epoch === null) return false;
    return (await verifySignedClientKeyBinding(s, { currentCustodyEpoch: epoch, now: now(), expectThumbprint: jwkThumbprint, expectScope: 'holder', erc1271Verifier: classifiedReads })).ok;
  };
}
