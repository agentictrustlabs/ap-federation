// Spec 465 §6.2.1. The operator's pins. Everything the observer reads is named
// here, per issuer: the public origin, the revision key, the two signed key
// facets, and the issuer chain's reader. A request selects a row by issuer and
// supplies nothing else that reaches a URL, a key, a contract or a chain.
import type { Address, Hex } from 'viem';

export type Hex32 = `0x${string}`;
export type Jwk = { kty: 'EC'; crv: 'P-256'; x: string; y: string };
export type Suite = 'es256-vc-jose' | 'es256-sd-jwt';

/** A signed `IssuerKeyFacetV1` and the UID of its anchor on the issuer's chain. Public data. */
export interface EnrolledFacet {
  suite: Suite;
  document: {
    facet: {
      type: 'IssuerKeyFacetV1'; subjectAgent: Address; suite: Suite; keyId: string; publicKeyJwk: Jwk;
      credentialTypes: string[]; validFrom: string; validUntil?: string;
    };
    facetHash: `sha256:${string}`;
    signature: Hex;
  };
  attestation: Hex32;
}

/** How the observer reads the issuer's chain. The finality service proves a block; the RPC answers at that block. */
export interface EnrolledChain {
  /** JSON-RPC endpoint of the issuer's chain. `https://`, no credentials or query in the URL. */
  rpc: string;
  /** Name of the Worker secret holding a read-only bearer token for `rpc`. Omit for an open gateway. */
  rpcSecret?: string;
  /** The chain's finality service: a service binding name, or its `https://…/v1/head` URL. Exactly one. */
  finality: { binding: string } | { url: string };
  /** The deployment epoch the finality service must report. */
  epoch: string;
  genesisHash: Hex32;
  /** `getBytes32Property(issuer, predicate)` on this resolver is the publication commitment. */
  resolver: Address;
  predicate: Hex32;
  attestationRegistry: Address;
}

export interface EnrolmentRow {
  /** `eip155:<chainId>:<lowercase address>`. */
  issuer: string;
  /** The issuer's Home origin, `https://<dns name>[:port]`. */
  home: string;
  /** The key that signs `/status/revision`. Pinned here; it is on no chain. */
  revisionKey: { keyId: string; publicKeyJwk: Jwk };
  /** One `es256-vc-jose` facet and one `es256-sd-jwt` facet. */
  facets: EnrolledFacet[];
  chain: EnrolledChain;
}

export interface ObserverPins {
  /** The observer's contract account on AP Commons: `eip155:3431798:<lowercase address>`. */
  observerId: string;
  /** The custodian of that account whose key the key service holds. Lowercase address. */
  custodian: Address;
  akcs: { baseUrl?: string; tenant: string; keyId: string };
}

function ensure(ok: unknown): asserts ok {
  if (!ok) throw Error('observer_unconfigured');
}
const plain = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && Object.getPrototypeOf(v) === Object.prototype;
const fields = (v: unknown, names: string, optional = ''): v is Record<string, unknown> => {
  if (!plain(v)) return false;
  const need = names.split(' '), may = optional ? optional.split(' ') : [];
  const keys = Object.keys(v);
  return need.every((k) => v[k] !== undefined) && keys.every((k) => need.includes(k) || may.includes(k));
};
const address = (v: unknown): v is Address => typeof v === 'string' && /^0x(?!0{40}$)[0-9a-f]{40}$/.test(v);
const hash = (v: unknown): v is Hex32 => typeof v === 'string' && /^0x(?!0{64}$)[0-9a-f]{64}$/.test(v);
const name = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9._:-]{1,128}$/.test(v);
const binding = (v: unknown): v is string => typeof v === 'string' && /^[A-Z][A-Z0-9_]{0,62}$/.test(v);
const jwk = (v: unknown): v is Jwk => fields(v, 'crv kty x y') && v.kty === 'EC' && v.crv === 'P-256' &&
  [v.x, v.y].every((c) => typeof c === 'string' && /^[A-Za-z0-9_-]{43}$/.test(c));

/** `eip155:<positive chain id>:<lowercase non-zero address>`, in exactly that spelling. */
export function parseAccount(id: unknown): { chainId: number; address: Address } | null {
  const m = typeof id === 'string' ? /^eip155:([1-9][0-9]{0,15}):(0x[0-9a-f]{40})$/.exec(id) : null;
  if (!m || !address(m[2]) || !Number.isSafeInteger(Number(m[1]))) return null;
  return { chainId: Number(m[1]), address: m[2] as Address };
}

/** An `https://` URL with no credentials, query or fragment, exactly as written. */
function httpsUrl(v: unknown, originOnly: boolean): v is string {
  if (typeof v !== 'string' || v.length > 512) return false;
  let u: URL;
  try { u = new URL(v); } catch { return false; }
  return u.protocol === 'https:' && !u.username && !u.password && !u.search && !u.hash &&
    (originOnly ? u.origin === v : u.href === v || u.origin === v);
}

export function parseObserverPins(raw: unknown): ObserverPins {
  const p: unknown = typeof raw === 'string' ? JSON.parse(raw) : raw;
  ensure(fields(p, 'akcs custodian observerId') && fields(p.akcs, 'keyId tenant', 'baseUrl'));
  const { baseUrl, tenant, keyId } = p.akcs as Record<string, unknown>;
  ensure(parseAccount(p.observerId) && address(p.custodian) && name(tenant) && name(keyId) &&
    p.custodian !== parseAccount(p.observerId)!.address && (baseUrl === undefined || httpsUrl(baseUrl, true)));
  return {
    observerId: p.observerId as string, custodian: p.custodian,
    akcs: { tenant, keyId, ...(baseUrl === undefined ? {} : { baseUrl: baseUrl as string }) },
  };
}

function parseRow(row: unknown, observer: { chainId: number; address: Address }): EnrolmentRow {
  ensure(fields(row, 'chain facets home issuer revisionKey'));
  const account = parseAccount(row.issuer);
  // The observer must be on another chain than the issuer, and must not be the issuer.
  ensure(account && account.chainId !== observer.chainId && account.address !== observer.address && httpsUrl(row.home, true));
  const key = row.revisionKey;
  ensure(fields(key, 'keyId publicKeyJwk') && typeof key.keyId === 'string' && /^[!-~]{1,2048}$/.test(key.keyId) && jwk(key.publicKeyJwk));

  ensure(Array.isArray(row.facets) && row.facets.length === 2);
  const points = new Set<string>([key.publicKeyJwk.x + '.' + key.publicKeyJwk.y]);
  const suites = new Set<string>(), ids = new Set<string>([key.keyId]);
  const facets = (row.facets as unknown[]).map((entry) => {
    ensure(fields(entry, 'attestation document suite') && fields(entry.document, 'facet facetHash signature'));
    const { facet, facetHash, signature } = entry.document as Record<string, unknown>;
    ensure(fields(facet, 'credentialTypes keyId publicKeyJwk subjectAgent suite type validFrom', 'validUntil'));
    ensure((entry.suite === 'es256-vc-jose' || entry.suite === 'es256-sd-jwt') && facet.suite === entry.suite &&
      facet.type === 'IssuerKeyFacetV1' && facet.subjectAgent === account.address &&
      typeof facet.keyId === 'string' && /^issuer-key:[A-Za-z0-9_.:-]{1,190}$/.test(facet.keyId) && jwk(facet.publicKeyJwk) &&
      Array.isArray(facet.credentialTypes) && facet.credentialTypes.length > 0 && facet.credentialTypes.length <= 32 &&
      facet.credentialTypes.every((t) => typeof t === 'string' && t.length > 0 && t.length <= 256) &&
      typeof facet.validFrom === 'string' && Number.isFinite(Date.parse(facet.validFrom)) &&
      (facet.validUntil === undefined || (typeof facet.validUntil === 'string' && Number.isFinite(Date.parse(facet.validUntil)))) &&
      typeof facetHash === 'string' && /^sha256:[0-9a-f]{64}$/.test(facetHash) &&
      typeof signature === 'string' && /^0x(?:[0-9a-fA-F]{2}){1,4096}$/.test(signature) && hash(entry.attestation));
    suites.add(entry.suite as string); ids.add(facet.keyId); points.add(facet.publicKeyJwk.x + '.' + facet.publicKeyJwk.y);
    return structuredClone(entry) as unknown as EnrolledFacet;
  });
  // Three different keys with three different names: revision, Bitstring lists, token list.
  ensure(suites.size === 2 && ids.size === 3 && points.size === 3);

  const chain = row.chain;
  ensure(fields(chain, 'attestationRegistry epoch finality genesisHash predicate resolver rpc', 'rpcSecret'));
  const finality = chain.finality;
  ensure(httpsUrl(chain.rpc, false) && (chain.rpcSecret === undefined || binding(chain.rpcSecret)) &&
    typeof chain.epoch === 'string' && /^[A-Za-z0-9_.:-]{1,64}$/.test(chain.epoch) && hash(chain.genesisHash) &&
    address(chain.resolver) && hash(chain.predicate) && address(chain.attestationRegistry) &&
    new Set([chain.resolver, chain.attestationRegistry, account.address]).size === 3 &&
    plain(finality) && Object.keys(finality).length === 1 &&
    ('binding' in finality ? binding(finality.binding)
      : httpsUrl(finality.url, false) && new URL(finality.url as string).pathname === '/v1/head'));
  return {
    issuer: row.issuer as string, home: row.home as string,
    revisionKey: { keyId: key.keyId, publicKeyJwk: { ...key.publicKeyJwk } }, facets,
    chain: structuredClone(chain) as unknown as EnrolledChain,
  };
}

/** Parse the whole table. One malformed row refuses the table: a partly read enrolment is not an enrolment. */
export function parseEnrolment(raw: unknown, observerId: string): Map<string, EnrolmentRow> {
  const observer = parseAccount(observerId);
  const rows: unknown = typeof raw === 'string' ? JSON.parse(raw) : raw;
  ensure(observer && Array.isArray(rows) && rows.length <= 256);
  const table = new Map<string, EnrolmentRow>();
  for (const row of rows as unknown[]) {
    const parsed = parseRow(row, observer);
    ensure(!table.has(parsed.issuer));
    table.set(parsed.issuer, parsed);
  }
  return table;
}
