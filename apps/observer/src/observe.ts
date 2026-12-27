// Spec 465 §6.2.1. One independent reading of one enrolled issuer's public
// status, and the observer's signed acknowledgement of it.
//
// The observer is told three things: the issuer, the publication sequence and
// the opaque on-chain commitment. It is not told the credential count or the
// inventory digest, and it refuses a request that carries them. Everything it
// reads is public: the issuer's chain, and five documents on the issuer's Home
// origin fetched as a stranger would fetch them.
import { checkTokenStatus } from '@agenticprimitives/privacy-credentials';
import {
  issuerPublicationObservationDigest, issuerStatusReadbackDigest, parseIssuerPublicationWitness, readIssuerRevision,
  type IssuerPublicationWitnessV1, type IssuerRevisionReadPorts, type IssuerStatusReadbackV1,
} from '@agenticprimitives/verifiable-credentials';
import { hashMessage, recoverAddress, type Address, type Hex } from 'viem';
import type { ChainView } from './chain.js';
import { parseAccount, type EnrolmentRow, type Hex32 } from './enrolment.js';

export interface ObserveInput { issuer: string; sequence: number; commitment: Hex32 }

/** Exactly `{ issuer, sequence, commitment }`. Any other member, spelling or type is not a request. */
export function parseObserveInput(value: unknown): ObserveInput | null {
  if (typeof value !== 'object' || value === null || Object.getPrototypeOf(value) !== Object.prototype) return null;
  const keys = Reflect.ownKeys(value);
  if (keys.length !== 3 || !['issuer', 'sequence', 'commitment'].every((k) => {
    const d = Object.getOwnPropertyDescriptor(value, k);
    return d !== undefined && d.enumerable === true && 'value' in d;
  })) return null;
  const { issuer, sequence, commitment } = value as Record<string, unknown>;
  if (typeof issuer !== 'string' || issuer.length > 80 || !parseAccount(issuer) ||
      typeof sequence !== 'number' || !Number.isSafeInteger(sequence) || sequence < 1 ||
      typeof commitment !== 'string' || !/^0x(?!0{64}$)[0-9a-f]{64}$/.test(commitment)) return null;
  return { issuer, sequence, commitment: commitment as Hex32 };
}

export type PublicRead = IssuerRevisionReadPorts['read'];

/**
 * `fetch` as the stranger's transport. A Worker's fetch carries no cookie, client certificate or stored
 * credential, and with `cache: 'no-store'` it consults no cache. `redirect: 'manual'` hands a 3xx back as the
 * response it is, which the reader refuses because it is not a 200. Only the enrolled origin is ever asked.
 */
export function publicRead(home: string, fetcher: (input: string, init: RequestInit) => Promise<Response> = fetch): PublicRead {
  return async (url, init) => {
    if (!url.startsWith(home + '/') || new URL(url).origin !== home || init.redirect !== 'error' ||
        init.credentials !== 'omit' || init.cache !== 'no-store') throw Error('not_the_public_origin');
    return fetcher(url, { method: 'GET', redirect: 'manual', cache: 'no-store', signal: init.signal, headers: { accept: '*/*' } });
  };
}

export interface ObserveDeps {
  /** `createChainReader(row, …)`: the issuer's chain at a block this Worker proved final. */
  view(commitment: Hex32): Promise<ChainView>;
  read: PublicRead;
  now(): number;
  timeoutMs?: number;
}

/**
 * Read the issuer's public status for exactly this sequence and commitment. The chain is viewed before the first
 * fetch and again after the last; both views must show the supplied commitment and the same keys. The answer is
 * the readback or null. A refusal is never explained to the caller and never partly answered.
 */
export async function observeIssuer(row: EnrolmentRow, input: ObserveInput, deps: ObserveDeps): Promise<IssuerStatusReadbackV1 | null> {
  if (input.issuer !== row.issuer) return null;
  const account = parseAccount(row.issuer)!;
  let sd: ChainView['facets']['es256-sd-jwt'] | undefined;
  let views = 0;
  const result = await readIssuerRevision({
    now: deps.now,
    read: deps.read,
    async readFinalized(issuer) {
      if (issuer !== row.issuer) throw Error('wrong_issuer');
      const v = await deps.view(input.commitment);
      views++;
      sd = v.facets['es256-sd-jwt'];
      return {
        issuer, sequence: input.sequence, authenticated: true, finalized: true, pending: false,
        observedAtMs: v.observedAtMs, freshUntilMs: v.freshUntilMs,
        revisionKey: row.revisionKey, vcKey: v.vcKey, sdKey: v.sdKey,
      };
    },
    // The Token Status List belongs to the SD-JWT suite. Its verifier takes the facet this Worker verified on
    // chain; the reader's copy of the pin must be that same key.
    async verifyTokenStatusList({ jwt, url, facet, nowSeconds }) {
      if (!sd || facet.keyId !== sd.keyId || facet.subjectAgent !== account.address ||
          facet.publicKeyJwk.x !== sd.publicKeyJwk.x || facet.publicKeyJwk.y !== sd.publicKeyJwk.y) return false;
      return (await checkTokenStatus({ idx: 0, uri: url }, jwt, { facet: sd, nowSeconds })).ok === true;
    },
  }, { home: row.home, issuer: row.issuer, timeoutMs: deps.timeoutMs ?? 8000 });
  // Two views, or it was not read before and after.
  return result.ok && views === 2 && result.readback.sequence === input.sequence ? result.readback : null;
}

/** Signs the observation digest with the observer account's custodian key. Returns 65 bytes, `r || s || v`. */
export interface WitnessSigner { sign(digest: Hex32): Promise<Hex> }

/** The longest a witness is offered as fresh. The vault's verifier allows at most this. */
export const WITNESS_LIFE_MS = 300_000;

/**
 * Acknowledge a readback. The observation is dated at the read, not at the signature, and is fresh for five
 * minutes from the read or until the lists expire, whichever is sooner.
 *
 * SIGNATURE FORM. The verifier calls `isValidSignature(D, signature)` on the observer's `AgentAccount`, where D is
 * the JCS SHA-256 digest of the seven-field observation. The account accepts a 65-byte signature by one of its
 * custodians over D itself or over the EIP-191 wrapping of D, `keccak256("\x19Ethereum Signed Message:\n32" || D)`.
 * This signer produces the wrapped form, so the key service is asked under `PERSONAL_SIGN_DIGEST` and never under
 * a purpose that signs bare digests. The signature is checked here against the pinned custodian before it leaves.
 */
export async function witnessFor(
  readback: IssuerStatusReadbackV1, pins: { observerId: string; custodian: Address }, signer: WitnessSigner,
): Promise<IssuerPublicationWitnessV1 | null> {
  const observedAtMs = readback.observedAtMs;
  const body = {
    type: 'IssuerPublicationObservationV1' as const, issuer: readback.issuer, observerId: pins.observerId,
    sequence: readback.sequence, receiptDigest: issuerStatusReadbackDigest(readback), observedAtMs,
    freshUntilMs: Math.min(observedAtMs + WITNESS_LIFE_MS, readback.expiresAt * 1000),
  };
  const digest = issuerPublicationObservationDigest(body);
  const signature = await signer.sign(digest);
  if (typeof signature !== 'string' || !/^0x[0-9a-f]{130}$/i.test(signature)) return null;
  const recovered = await recoverAddress({ hash: hashMessage({ raw: digest }), signature });
  if (recovered.toLowerCase() !== pins.custodian) return null;
  const witness = { ...body, signature };
  return parseIssuerPublicationWitness(witness) ? witness : null;
}
