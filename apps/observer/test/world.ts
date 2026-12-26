// A whole issuer, faked from the outside in: its Home origin (five public documents signed with real ES256
// keys), its chain (a JSON-RPC that answers only what the observer asks, with a real secp256k1 custodian behind the
// issuer account's ERC-1271), and its chain's finality service. Plus the observer's own custodian key behind a
// stand-in key service, and an AP Commons that hosts the observer's account for the vault's rules.
import { createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { CompactSign } from 'jose';
import { attestationRegistryReadAbi, computeAttestationUid } from '@agenticprimitives/attestations';
import { computeFacetHash } from '@agenticprimitives/privacy-credentials';
import {
  buildStatusListCredential, createStatusBitstring, encodeStatusList, issueStatusRevision, issueVcJwt,
} from '@agenticprimitives/verifiable-credentials';
import {
  decodeFunctionData, encodeFunctionResult, hashMessage, keccak256, numberToHex, pad, parseAbi, recoverAddress, toBytes,
  zeroAddress, zeroHash, type Address, type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import type { Checkpoint, Rpc } from '../src/chain.js';
import type { EnrolmentRow, Hex32, Suite } from '../src/enrolment.js';

export const ISSUER_CHAIN = 3432073;
export const COMMONS = 3431798;
export const issuerAddress = ('0x' + 'ab'.repeat(20)) as Address;
export const issuer = 'eip155:' + ISSUER_CHAIN + ':' + issuerAddress;
export const observerAddress = ('0x' + 'cd'.repeat(20)) as Address;
export const observerId = 'eip155:' + COMMONS + ':' + observerAddress;
export const home = 'https://home.example.invalid';
export const rpcUrl = 'https://rpc.town.example.invalid/';
export const finalityUrl = 'https://finality.town.example.invalid/v1/head';
export const kmsUrl = 'https://kms.example.invalid';
export const resolver = ('0x' + '1e'.repeat(20)) as Address;
export const registry = ('0x' + '2f'.repeat(20)) as Address;
export const predicate = keccak256(toBytes('test.publication')) as Hex32;
export const genesisHash = keccak256(toBytes('genesis')) as Hex32;
export const commitment = keccak256(toBytes('commitment-9')) as Hex32;
export const epoch = 'ep_test';
export const sequence = 9;
export const issuedAt = 1_790_000_000;
export const expiresAt = issuedAt + 48 * 3600;

const profileAbi = parseAbi(['function getBytes32Property(address agent, bytes32 predicate) view returns (bytes32)']);
const erc1271Abi = parseAbi(['function isValidSignature(bytes32 digest, bytes signature) view returns (bytes4)']);
export const sha = (text: string) => 'sha256:' + createHash('sha256').update(text).digest('hex');

async function keyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const { x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return {
    pair, publicKeyJwk: { kty: 'EC' as const, crv: 'P-256' as const, x: x!, y: y! },
    signer: {
      alg: 'ES256' as const,
      sign: async (message: Uint8Array) =>
        new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, message as BufferSource)),
    },
  };
}

/** What `AgentAccount.isValidSignature` does with a 65-byte signature: a custodian over the hash, or over its EIP-191 wrapping. */
export async function accountAccepts(custodians: readonly Address[], digest: Hex, signature: Hex): Promise<boolean> {
  if (!/^0x[0-9a-f]{130}$/i.test(signature)) return false;
  for (const hash of [digest, hashMessage({ raw: digest })]) {
    try {
      const signer = await recoverAddress({ hash, signature });
      if (custodians.includes(signer)) return true;
    } catch { /* not a signature over this form */ }
  }
  return false;
}
const magic = (ok: boolean) => pad(ok ? '0x1626ba7e' : '0xffffffff', { dir: 'right', size: 32 });

export async function world() {
  const issuerCustodian = privateKeyToAccount(('0x' + '11'.repeat(32)) as Hex);
  const observerCustodian = privateKeyToAccount(('0x' + '42'.repeat(32)) as Hex);
  const publication = await keyPair(), bit = await keyPair(), sd = await keyPair();
  const bitId = 'issuer-key:vc-jose:one', sdId = 'issuer-key:sd-jwt:one', revisionKeyId = 'issuer-publication:one';
  const did = 'did:web:home.example.invalid:a:' + issuerAddress;
  const date = (seconds: number) => new Date(seconds * 1000).toISOString();

  // ── the Home origin ───────────────────────────────────────────────
  const listUrl = (key: string, purpose: string) => home + '/status/' + encodeURIComponent(key) + '/' + purpose + '/0';
  async function bitstring(purpose: 'revocation' | 'suspension', signedBy = bit) {
    const url = listUrl(bitId, purpose);
    const vc = buildStatusListCredential({
      issuerDid: did, listId: url, purpose, encodedList: await encodeStatusList(createStatusBitstring()),
      validFrom: date(issuedAt), validUntil: date(expiresAt),
    });
    const body = await issueVcJwt(vc, {
      facet: { keyId: bitId, suite: 'es256-vc-jose', subjectAgent: issuerAddress, publicKeyJwk: signedBy.publicKeyJwk },
      signer: signedBy.signer,
    });
    return { url, body };
  }
  const tokenUrl = listUrl(sdId, 'token');
  const token = (signedBy = sd) => new CompactSign(Buffer.from(JSON.stringify({
    sub: tokenUrl, iat: issuedAt, exp: expiresAt,
    status_list: { bits: 2, lst: deflateSync(Buffer.alloc(131072 / 4)).toString('base64url') },
  }))).setProtectedHeader({ alg: 'ES256', typ: 'statuslist+jwt', kid: sdId }).sign(signedBy.pair.privateKey);
  const lists = {
    revocation: await bitstring('revocation'), suspension: await bitstring('suspension'),
    token: { url: tokenUrl, body: await token() },
  };
  const revisionUrl = home + '/status/revision';
  const revisionOf = (seq: number) => issueStatusRevision({
    issuer, url: revisionUrl, sequence: seq, issuedAt, expiresAt, lists, keyId: revisionKeyId, signer: publication.signer,
  });
  const revision = await revisionOf(sequence);
  const method = (keyId: string, jwk: object) => ({ id: did + '#' + keyId, type: 'JsonWebKey', controller: did, publicKeyJwk: jwk });
  const didUrl = home + '/a/' + issuerAddress + '/did.json';
  type Route = { media: string; body: string; status?: number; location?: string };
  const routes = new Map<string, Route>([
    [didUrl, { media: 'application/did+json', body: JSON.stringify({
      '@context': ['https://www.w3.org/ns/did/v1'], id: did,
      verificationMethod: [method(bitId, bit.publicKeyJwk), method(sdId, sd.publicKeyJwk)],
      assertionMethod: [did + '#' + bitId, did + '#' + sdId],
    }) }],
    [revisionUrl, { media: 'application/ap-status-revision+jwt', body: revision }],
    [lists.revocation.url, { media: 'application/vc+jwt', body: lists.revocation.body }],
    [lists.suspension.url, { media: 'application/vc+jwt', body: lists.suspension.body }],
    [lists.token.url, { media: 'application/statuslist+jwt', body: lists.token.body }],
  ]);
  const requests: { url: string; init: RequestInit }[] = [];
  const state = {
    ms: issuedAt * 1000 + 60_000,
    onHomeRead: (_url: string, _count: number) => {},
    /** The commitment the resolver answers, by how many times it has been asked. */
    commitmentAt: (_asked: number, _block: unknown): Hex => commitment,
    issuerCode: '0x6080604052' as Hex,
    contentRevoked: false,
    finalityAnswer: undefined as unknown,
    signerKey: observerCustodian,
  };
  const now = () => state.ms;
  const homeFetch = async (url: string, init: RequestInit): Promise<Response> => {
    requests.push({ url, init });
    state.onHomeRead(url, requests.filter((r) => r.url === url).length);
    const route = routes.get(url);
    if (!route) return new Response('missing', { status: 404, headers: { 'content-type': 'text/plain' } });
    if (route.location) return new Response(null, { status: route.status ?? 302, headers: { location: route.location } });
    return new Response(route.body, { status: route.status ?? 200, headers: { 'content-type': route.media } });
  };

  // ── the key facets and their anchors ──────────────────────────────
  async function enrolledFacet(suite: Suite, keyId: string, jwk: typeof bit.publicKeyJwk) {
    const facet = {
      type: 'IssuerKeyFacetV1' as const, subjectAgent: issuerAddress, keyId, suite, publicKeyJwk: jwk,
      credentialTypes: ['EstateMember'], validFrom: date(issuedAt - 3600),
    };
    const facetHash = await computeFacetHash(facet);
    const credentialHash = ('0x' + facetHash.slice(7)) as Hex32;
    const signature = await issuerCustodian.signMessage({ message: { raw: credentialHash } });
    const fields = {
      issuer: issuerAddress, subject: issuerAddress, credentialType: keccak256(toBytes('issuer-key-facet')),
      schemaId: keccak256(toBytes('ap.issuer-key-facet.v1')), credentialHash,
    };
    const uid = computeAttestationUid({ ...fields, party2: zeroAddress, refUID: zeroHash, salt: BigInt(credentialHash) });
    const anchored = {
      uid, schemaId: fields.schemaId, credentialType: fields.credentialType, credentialHash, refUID: zeroHash,
      bilateralConsentRef: zeroHash, offchainCredentialStatusList: zeroHash, epochBucket: 1n, revocationEpochBucket: 0n,
      subject: issuerAddress, party2: zeroAddress, issuer: issuerAddress,
    };
    return { entry: { suite, document: { facet, facetHash, signature }, attestation: uid as Hex32 }, anchored };
  }
  const vcFacet = await enrolledFacet('es256-vc-jose', bitId, bit.publicKeyJwk);
  const sdFacet = await enrolledFacet('es256-sd-jwt', sdId, sd.publicKeyJwk);
  const anchors = new Map([vcFacet, sdFacet].map((f) => [f.anchored.uid as string, f.anchored]));

  // ── the issuer's chain and its finality service ───────────────────
  const blocks = new Map<number, Checkpoint>();
  let head: Checkpoint;
  function mine(height: number) {
    head = {
      height, hash: keccak256(toBytes('block-' + height)) as Hex32, stateRoot: keccak256(toBytes('state-' + height)) as Hex32,
      timestamp: Math.floor(state.ms / 1000) - 2, epoch,
    };
    blocks.set(height, head);
  }
  mine(100);
  const calls: { method: string; to?: string; block: unknown }[] = [];
  let asked = 0;
  const rpc: Rpc = async (method, params) => {
    if (method === 'eth_chainId') return numberToHex(ISSUER_CHAIN);
    if (method === 'eth_getBlockByNumber') {
      if (params[0] === '0x0') return { hash: genesisHash };
      const b = blocks.get(Number(params[0]));
      return b ? { hash: b.hash, stateRoot: b.stateRoot, number: numberToHex(b.height), timestamp: numberToHex(b.timestamp) } : null;
    }
    if (method === 'eth_getCode') {
      calls.push({ method, to: params[0] as string, block: params[1] });
      return params[0] === issuerAddress ? state.issuerCode : '0x';
    }
    if (method !== 'eth_call') throw Error('unexpected method');
    const [{ to, data }, block] = params as [{ to: Address; data: Hex }, unknown];
    calls.push({ method, to, block });
    if (to === resolver) {
      const { args } = decodeFunctionData({ abi: profileAbi, data });
      if (args[0].toLowerCase() !== issuerAddress || args[1] !== predicate) return zeroHash;
      return state.commitmentAt(++asked, block);
    }
    if (to === issuerAddress) {
      const { args } = decodeFunctionData({ abi: erc1271Abi, data });
      return magic(await accountAccepts([issuerCustodian.address], args[0], args[1]));
    }
    if (to === registry) {
      const { functionName, args } = decodeFunctionData({ abi: attestationRegistryReadAbi, data });
      if (functionName === 'getAttestation') {
        const row = anchors.get(args[0]);
        if (!row) throw Error('execution reverted');
        return encodeFunctionResult({ abi: attestationRegistryReadAbi, functionName, result: row as never });
      }
      const answer = functionName === 'isValid' ? anchors.has(args[0]) && !state.contentRevoked : state.contentRevoked;
      return encodeFunctionResult({ abi: attestationRegistryReadAbi, functionName, result: answer as never });
    }
    throw Error('unexpected contract');
  };
  const finality = { verifiedHead: async () => (state.finalityAnswer === undefined ? { ...head } : state.finalityAnswer) as Checkpoint | null };

  const row: EnrolmentRow = {
    issuer, home, revisionKey: { keyId: revisionKeyId, publicKeyJwk: publication.publicKeyJwk },
    facets: [vcFacet.entry, sdFacet.entry],
    chain: { rpc: rpcUrl, finality: { url: finalityUrl }, epoch, genesisHash, resolver, predicate, attestationRegistry: registry },
  };
  const pins = { observerId, custodian: observerCustodian.address.toLowerCase() as Address, akcs: { baseUrl: kmsUrl, tenant: 'observer-test', keyId: 'k-1' } };

  // ── a stand-in key service: signs the digest it is handed and records the purpose ──
  const purposes: string[] = [];
  const kmsFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    const ok = (b: unknown) => new Response(JSON.stringify(b), { status: 200, headers: { 'content-type': 'application/json' } });
    const key = state.signerKey;
    if (url.endsWith('/public-key')) return ok({ ethereumAddress: key.address, protectionLevel: 'CVM_WRAPPED' });
    if (url.endsWith('/sign')) {
      const raw = input instanceof Request ? await input.text() : init?.body;
      const body = JSON.parse(typeof raw === 'string' ? raw : new TextDecoder().decode(raw as Uint8Array)) as { digest: Hex; signingPurpose: string };
      purposes.push(body.signingPurpose);
      return ok({ signature: await key.sign({ hash: body.digest }), signatureEncoding: 'RSV_65', signerAddress: key.address, keyId: 'k-1', protectionLevel: 'CVM_WRAPPED' });
    }
    return new Response('{}', { status: 404 });
  }) as typeof fetch;

  return {
    row, pins, state, now, rpc, finality, homeFetch, kmsFetch, purposes, routes, requests, calls, lists, revision, revisionOf,
    revisionUrl, didUrl, bitstring, token, issuerCustodian, observerCustodian,
    head: () => head,
    /** Move the clock, and mine a block so the chain stays live. */
    advance(ms: number) { state.ms += ms; mine(head.height + 1); },
    mine,
  };
}
export type World = Awaited<ReturnType<typeof world>>;
