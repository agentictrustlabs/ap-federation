// Spec 465 §6.2.1. The observer's own view of the issuer's chain.
//
// The chain's finality service names a block it proved final. Every contract
// read is then bound to that block's hash (EIP-1898, canonical required), and
// the block is read back by number at entry and at exit. Nothing here reads a
// log, and nothing here trusts a `finalized` tag: Besu QBFT serves none.
//
// One view answers four questions about one issuer at one final block:
//   - is the publication commitment on chain exactly the one supplied?
//   - is it still that at the latest block (nothing newer is waiting)?
//   - is the issuer a contract account?
//   - are both enrolled key facets signed by the issuer and anchored, unrevoked?
// Any "no", any unreadable answer and any movement of the block is a throw.
import { attestationRegistryReadAbi, computeAttestationUid, isAttestationValid, verifyAnchoredCredential } from '@agenticprimitives/attestations';
import { issuerKeyFacetValidAt, verifyIssuerKeyBinding } from '@agenticprimitives/privacy-credentials';
import { decodeFunctionResult, encodeFunctionData, keccak256, numberToHex, parseAbi, toBytes, zeroAddress, zeroHash, type Address, type Hex } from 'viem';
import { parseAccount, type EnrolledFacet, type EnrolmentRow, type Hex32, type Jwk } from './enrolment.js';

/** What a chain's finality service answers (`verifiedHead()` over a binding, `GET /v1/head` over HTTP). */
export interface Checkpoint { height: number; hash: Hex32; stateRoot: Hex32; timestamp: number; epoch: string }
export interface Finality { verifiedHead(): Promise<Checkpoint | null> }
export type Rpc = (method: string, params: unknown[]) => Promise<unknown>;
type Fetch = (input: string, init: RequestInit) => Promise<Response>;

export const MAX_HEAD_AGE_MS = 300_000;
const ERC1271_MAGIC = '0x1626ba7e';
const profileAbi = parseAbi(['function getBytes32Property(address agent, bytes32 predicate) view returns (bytes32)']);
const erc1271Abi = parseAbi(['function isValidSignature(bytes32 digest, bytes signature) view returns (bytes4)']);
const FACET_TYPE = keccak256(toBytes('issuer-key-facet'));
const FACET_SCHEMA = keccak256(toBytes('ap.issuer-key-facet.v1'));

function ensure(ok: unknown, reason = 'chain_view_refused'): asserts ok {
  if (!ok) throw Error(reason);
}
const hash = (v: unknown): v is Hex32 => typeof v === 'string' && /^0x(?!0{64}$)[0-9a-f]{64}$/.test(v);
const quantity = (v: unknown): v is Hex => typeof v === 'string' && /^0x(0|[1-9a-f][0-9a-f]{0,15})$/.test(v);

/** Read at most `limit` bytes of a response body as UTF-8 text. A longer body is refused, not truncated. */
async function boundedText(response: Response, limit: number): Promise<string> {
  ensure(response.body);
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let text = '', size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      ensure(size <= limit);
      text += decoder.decode(value, { stream: true });
    }
  } finally { await reader.cancel().catch(() => undefined); }
  return text + decoder.decode();
}

/**
 * One JSON-RPC call per request to the pinned endpoint. No redirect is followed, so a read token can reach only
 * the URL the operator enrolled. No batching and no shared scheduler: concurrent Worker events share nothing.
 */
export function jsonRpc(url: string, token: string | undefined, fetcher: Fetch = fetch, timeoutMs = 4000): Rpc {
  ensure(token === undefined || (typeof token === 'string' && /^[^\s]{1,4096}$/.test(token)), 'missing_read_binding');
  let id = 0;
  return async (method, params) => {
    ensure(['eth_chainId', 'eth_getBlockByNumber', 'eth_getCode', 'eth_call'].includes(method));
    const mine = ++id;
    const response = await fetcher(url, {
      method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(timeoutMs),
      headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
      body: JSON.stringify({ jsonrpc: '2.0', id: mine, method, params }),
    });
    ensure(response.status === 200, 'rpc_unavailable');
    const answer = JSON.parse(await boundedText(response, 262_144)) as Record<string, unknown>;
    ensure(answer && answer.jsonrpc === '2.0' && answer.id === mine && !('error' in answer) && 'result' in answer, 'rpc_unavailable');
    return answer.result;
  };
}

/**
 * The finality service answers "no head now" (`null` over a binding, HTTP 503) whenever a block arrives while it
 * checks seals. That happens once per block, so a reading that crosses a block boundary would be refused there every
 * time. The service's own "no head now" is asked again, at most `tries` times in all, `pauseMs` apart: the same call
 * to the same service. A malformed answer, another status and a thrown call are not asked again.
 */
export const HEAD_TRIES = 3;
export const HEAD_PAUSE_MS = 700;
export async function askAgain<T>(once: () => Promise<T | 'later'>, tries = HEAD_TRIES, pauseMs = HEAD_PAUSE_MS): Promise<T | null> {
  for (let attempt = 1; ; attempt++) {
    const answer = await once();
    if (answer !== 'later') return answer;
    if (attempt >= tries) return null;
    await new Promise((resolve) => setTimeout(resolve, pauseMs));
  }
}

/** The finality service over HTTP: `GET <url>` answers the checkpoint, 503 for "no head now", anything else for "none". */
export function httpFinality(url: string, fetcher: Fetch = fetch, timeoutMs = 4000, tries = HEAD_TRIES, pauseMs = HEAD_PAUSE_MS): Finality {
  return {
    verifiedHead: () => askAgain<Checkpoint | null>(async () => {
      const response = await fetcher(url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(timeoutMs), headers: { accept: 'application/json' } });
      if (response.status !== 200 || !response.headers.get('content-type')?.toLowerCase().startsWith('application/json')) {
        await response.body?.cancel().catch(() => undefined);
        return response.status === 503 ? 'later' : null;
      }
      return JSON.parse(await boundedText(response, 4096)) as Checkpoint | null;
    }, tries, pauseMs),
  };
}

/** A checkpoint with exactly the five members, each well formed. Anything else is no checkpoint. */
export function checkpoint(value: unknown, epoch: string): Checkpoint {
  const p = value as Checkpoint;
  ensure(p && typeof p === 'object' && Object.getPrototypeOf(p) === Object.prototype &&
    Object.keys(p).sort().join(' ') === 'epoch hash height stateRoot timestamp' &&
    Number.isSafeInteger(p.height) && p.height > 0 && hash(p.hash) && hash(p.stateRoot) &&
    Number.isSafeInteger(p.timestamp) && p.timestamp > 0 && p.epoch === epoch, 'head_not_final');
  return { height: p.height, hash: p.hash, stateRoot: p.stateRoot, timestamp: p.timestamp, epoch: p.epoch };
}

export interface ChainView {
  point: Checkpoint;
  /** The block's own time and the end of its five minutes, in ms. */
  observedAtMs: number;
  freshUntilMs: number;
  vcKey: { keyId: string; publicKeyJwk: Jwk };
  sdKey: { keyId: string; publicKeyJwk: Jwk };
  /** The two verified facets, for the token list verifier. */
  facets: Record<'es256-vc-jose' | 'es256-sd-jwt', EnrolledFacet['document']['facet']>;
}

export interface ChainDeps { finality: Finality; rpc: Rpc; now(): number }

/**
 * A reader of one enrolled issuer's chain. `view(commitment)` answers only when the supplied commitment is the
 * issuer's at a block this reader proved final, and at the latest block, and both facets are live at that block.
 */
export function createChainReader(row: EnrolmentRow, deps: ChainDeps) {
  const account = parseAccount(row.issuer);
  ensure(account);
  const { chainId, address: issuer } = account;
  const { resolver, predicate, attestationRegistry, genesisHash, epoch } = row.chain;
  const { rpc, now } = deps;

  const fresh = (point: Checkpoint, at: number) =>
    ensure(Number.isSafeInteger(at) && at >= point.timestamp * 1000 && at < point.timestamp * 1000 + MAX_HEAD_AGE_MS, 'head_not_final');
  // The block at this height, as the gateway serves it now, must be the proved one.
  async function canonical(point: Checkpoint) {
    const b = await rpc('eth_getBlockByNumber', [numberToHex(point.height), false]) as Record<string, unknown> | null;
    ensure(b && b.hash === point.hash && b.stateRoot === point.stateRoot && b.number === numberToHex(point.height) &&
      quantity(b.timestamp) && BigInt(b.timestamp) === BigInt(point.timestamp), 'head_changed');
  }

  return async function view(commitment: Hex32): Promise<ChainView> {
    ensure(hash(commitment));
    const point = checkpoint(await deps.finality.verifiedHead(), epoch);
    fresh(point, now());
    const [id, genesis] = await Promise.all([rpc('eth_chainId', []), rpc('eth_getBlockByNumber', ['0x0', false]), canonical(point)]);
    ensure(id === numberToHex(chainId) && (genesis as { hash?: unknown } | null)?.hash === genesisHash, 'wrong_chain');

    // Every state read below names the proved block by hash and requires it to be canonical.
    const at = { blockHash: point.hash, requireCanonical: true };
    const call = (to: Address, data: Hex, block: unknown = at) => rpc('eth_call', [{ to, data }, block]) as Promise<Hex>;
    const pinned = {
      async readContract(args: { address: Address; abi: typeof attestationRegistryReadAbi; functionName: 'getAttestation' | 'isValid' | 'isContentRevoked'; args: readonly [Hex] }) {
        ensure(args.address === attestationRegistry);
        const data = await call(args.address, encodeFunctionData(args as Parameters<typeof encodeFunctionData>[0]));
        return decodeFunctionResult({ abi: args.abi, functionName: args.functionName, data });
      },
    };
    const property = encodeFunctionData({ abi: profileAbi, functionName: 'getBytes32Property', args: [issuer, predicate] });
    const [code, final, latest] = await Promise.all([
      rpc('eth_getCode', [issuer, at]), call(resolver, property), call(resolver, property, 'latest'),
    ]);
    // A deployed contract account, and not an EIP-7702 designator (0xef0100 || address).
    ensure(typeof code === 'string' && /^0x(?:[0-9a-f]{2})+$/i.test(code) && !/^0xef0100/i.test(code), 'issuer_not_contract');
    ensure(final === commitment && latest === commitment, 'commitment_mismatch');

    const seconds = Math.floor(now() / 1000);
    const checked = await Promise.all(row.facets.map(async ({ document, attestation }) => {
      const credentialHash = ('0x' + document.facetHash.slice(7)) as Hex32;
      const expected = { issuer, subject: issuer, credentialType: FACET_TYPE, schemaId: FACET_SCHEMA, credentialHash };
      const uid = computeAttestationUid({ ...expected, party2: zeroAddress, refUID: zeroHash, salt: BigInt(credentialHash) });
      ensure(uid === attestation, 'facet_not_live');
      const target = { registry: attestationRegistry, uid };
      const bound = await verifyIssuerKeyBinding(document, {
        // The issuer's own ERC-1271 answer over the facet digest, at the proved block.
        async verifySaSignature({ signer, facetHash, signature }) {
          if (signer !== issuer || facetHash !== document.facetHash) return false;
          const magic = await call(issuer, encodeFunctionData({ abi: erc1271Abi, functionName: 'isValidSignature', args: [credentialHash, signature] }));
          return typeof magic === 'string' && magic.length === 66 && magic.slice(0, 10).toLowerCase() === ERC1271_MAGIC;
        },
        async checkAttestation({ subjectAgent, facetHash }) {
          if (subjectAgent !== issuer || facetHash !== document.facetHash) return false;
          const anchored = await verifyAnchoredCredential(pinned, { ...target, expected });
          if (!anchored.ok) return false;
          const a = anchored.attestation;
          return a.uid === uid && a.refUID === zeroHash && a.party2 === zeroAddress && a.bilateralConsentRef === zeroHash &&
            a.offchainCredentialStatusList === zeroHash && await isAttestationValid(pinned, target) === true;
        },
      });
      ensure(bound.ok && issuerKeyFacetValidAt(bound.facet, seconds), 'facet_not_live');
      return document.facet;
    }));
    const vc = checked.find((f) => f.suite === 'es256-vc-jose'), sd = checked.find((f) => f.suite === 'es256-sd-jwt');
    ensure(vc && sd, 'facet_not_live');

    // Exit: the proved block is still the canonical one at its height, and still fresh.
    await canonical(point);
    const end = now();
    fresh(point, end);
    ensure(checked.every((f) => issuerKeyFacetValidAt(f, Math.floor(end / 1000))), 'facet_not_live');
    return {
      point, observedAtMs: point.timestamp * 1000, freshUntilMs: point.timestamp * 1000 + MAX_HEAD_AGE_MS,
      vcKey: { keyId: vc.keyId, publicKeyJwk: { ...vc.publicKeyJwk } },
      sdKey: { keyId: sd.keyId, publicKeyJwk: { ...sd.publicKeyJwk } },
      facets: { 'es256-vc-jose': vc, 'es256-sd-jwt': sd },
    };
  };
}
