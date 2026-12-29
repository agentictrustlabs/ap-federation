// Spec 465 §6.2.1. The observer end to end over fakes with real signatures: the issuer's five public documents
// (ES256), its key facets and their anchors (secp256k1 behind ERC-1271), and the observer's own witness, which
// must pass the estate vault's rules as they are written in ./vault-rules.ts.
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  issuerPublicationObservationDigest, issuerPublicationWitnessRef, issuerStatusReadbackDigest,
  parseIssuerPublicationWitness, parseIssuerStatusReadback,
  type IssuerPublicationWitnessV1, type IssuerStatusReadbackV1,
} from '@agenticprimitives/verifiable-credentials';
import { hashMessage, keccak256, recoverAddress, toBytes, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { createChainReader } from '../src/chain.js';
import { parseEnrolment, parseObserverPins, type Hex32 } from '../src/enrolment.js';
import { BUDGET, BUDGET_WINDOW_MS, createKeeper, KEEP_MS, LIMITED, RETRY_AFTER_MS, type Kept } from '../src/keeper.js';
import { observeIssuer, parseObserveInput, publicRead, witnessFor, type WitnessSigner } from '../src/observe.js';
import { jcsSha256, verifyAsVault, type VerifierChain } from './vault-rules.js';
import {
  accountAccepts, commitment, COMMONS, finalityUrl, home, issuer, issuerAddress, kmsUrl, observerAddress, observerId,
  rpcUrl, sequence, sha, world, type World,
} from './world.js';

vi.mock('cloudflare:workers', () => ({
  WorkerEntrypoint: class { ctx: unknown; env: unknown; constructor(ctx: unknown, env: unknown) { this.ctx = ctx; this.env = env; } },
  DurableObject: class { ctx: unknown; env: unknown; constructor(ctx: unknown, env: unknown) { this.ctx = ctx; this.env = env; } },
}));
afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); });

const input = { issuer, sequence, commitment };

function observerOf(w: World) {
  const view = createChainReader(w.row, { finality: w.finality, rpc: w.rpc, now: w.now });
  const counts = { reads: 0, signs: 0 };
  const signer: WitnessSigner = { sign: (digest) => w.state.signerKey.signMessage({ message: { raw: digest } }) };
  let stored: Kept | undefined;
  const read = () => observeIssuer(w.row, input, { view, read: publicRead(home, w.homeFetch), now: w.now });
  const raw = createKeeper({
    now: w.now,
    read: (i) => { counts.reads++; return observeIssuer(w.row, i, { view, read: publicRead(home, w.homeFetch), now: w.now }); },
    sign: (readback) => { counts.signs++; return witnessFor(readback, w.pins, signer); },
    load: async () => stored, save: async (kept) => { stored = structuredClone(kept); },
  });
  // Typed for the tests that never reach the budget; `raw` answers LIMITED as it is.
  const keeper = {
    observe: async (i: typeof input) => await raw.observe(i) as IssuerStatusReadbackV1 | null,
    observation: async (i: typeof input) => await raw.observation(i) as IssuerPublicationWitnessV1 | null,
  };
  return { keeper, raw, counts, read, stored: () => stored };
}

/** AP Commons as the vault's verifier sees it: the observer's account, its custodians, two recent blocks. */
function commons(w: World, over: { custodians?: Address[]; code?: Hex; chainId?: number; ageMs?: number } = {}): VerifierChain {
  const custodians = over.custodians ?? [w.observerCustodian.address];
  const at = () => BigInt(Math.floor((w.now() - (over.ageMs ?? 3000)) / 1000));
  return {
    getChainId: async () => over.chainId ?? COMMONS,
    getBlock: async ({ blockTag }) => blockTag === 'finalized'
      ? { number: 50n, hash: keccak256(toBytes('c50')), timestamp: at() }
      : { number: 51n, hash: keccak256(toBytes('c51')), timestamp: at() + 1n },
    getCode: async ({ address }) => (address === observerAddress ? over.code ?? '0x6080604052' : '0x'),
    isValidSignature: async ({ digest, signature }) => (await accountAccepts(custodians, digest, signature) ? '0x1626ba7e' : '0xffffffff'),
  };
}
const vault = (w: World, chain = commons(w)) => ({ issuer, observerId, now: w.now, chain });

describe('the happy path', () => {
  it('reads the public status as a stranger and answers the readback of the exact bytes', async () => {
    const w = await world();
    const { keeper } = observerOf(w);
    const readback = await keeper.observe(input);
    expect(readback).toEqual({
      type: 'IssuerStatusReadbackV1', issuer, sequence, revisionDigest: sha(w.revision),
      listDigests: { revocation: sha(w.lists.revocation.body), suspension: sha(w.lists.suspension.body), token: sha(w.lists.token.body) },
      issuedAt: 1_790_000_000, expiresAt: 1_790_000_000 + 48 * 3600, observedAtMs: w.now(),
    });
    expect(parseIssuerStatusReadback(readback, issuer)).toEqual(readback);

    // Seven direct requests to the enrolled origin: the document and the revision twice, each list once.
    expect(w.requests.map((r) => r.url)).toEqual([
      w.didUrl, w.revisionUrl, w.lists.revocation.url, w.lists.suspension.url, w.lists.token.url, w.didUrl, w.revisionUrl,
    ]);
    for (const { url, init } of w.requests) {
      expect(new URL(url).origin).toBe(home);
      expect(init).toMatchObject({ method: 'GET', redirect: 'manual', cache: 'no-store' });
      expect(Object.keys(init.headers as object)).toEqual(['accept']);
      expect(init.signal).toBeInstanceOf(AbortSignal);
    }
    // Every state read names the proved block by hash, except the one "latest" comparison in each of the two views.
    const pinned = { blockHash: w.head().hash, requireCanonical: true };
    const latest = w.calls.filter((c) => c.block === 'latest');
    expect(latest).toHaveLength(2);
    expect(latest.every((c) => c.method === 'eth_call')).toBe(true);
    for (const c of w.calls) if (c.block !== 'latest') expect(c.block).toEqual(pinned);
    expect(w.calls.filter((c) => c.method === 'eth_getCode')).toHaveLength(2);
  });

  it('signs a witness that passes the vault rules, in the form the account accepts for the raw digest', async () => {
    const w = await world();
    const { keeper, counts } = observerOf(w);
    const readback = (await keeper.observe(input))!;
    const witness = (await keeper.observation(input))!;
    expect(counts).toEqual({ reads: 1, signs: 1 });

    const receiptDigest = issuerStatusReadbackDigest(readback);
    expect(receiptDigest).toBe('0x' + jcsSha256(readback));
    expect(witness).toMatchObject({
      type: 'IssuerPublicationObservationV1', issuer, observerId, sequence, receiptDigest,
      observedAtMs: readback.observedAtMs, freshUntilMs: readback.observedAtMs + 300_000,
    });
    const parsed = parseIssuerPublicationWitness(witness)!;
    expect(parsed).not.toBeNull();
    // 65 bytes by the custodian over the EIP-191 wrapping of the digest; the vault hands the account the digest itself.
    const digest = issuerPublicationObservationDigest(parsed.body);
    expect(digest).toBe('0x' + jcsSha256(parsed.body));
    expect(witness.signature).toMatch(/^0x[0-9a-f]{130}$/);
    expect(await recoverAddress({ hash: hashMessage({ raw: digest }), signature: witness.signature })).toBe(w.observerCustodian.address);
    expect(await recoverAddress({ hash: digest, signature: witness.signature })).not.toBe(w.observerCustodian.address);

    const binding = { issuer, observerId, sequence, receiptDigest };
    const evidence = await verifyAsVault(vault(w), binding, witness);
    expect(evidence).toMatchObject({ ...binding, observedAtMs: readback.observedAtMs });
    expect(evidence!.observerRef).toBe(issuerPublicationWitnessRef(witness));
    // The receipt store requires the witness to be dated no earlier than the readback it acknowledges.
    expect(evidence!.observedAtMs).toBeGreaterThanOrEqual(readback.observedAtMs);
  });
});

describe('the vault rules refuse what they should', () => {
  async function signed() {
    const w = await world();
    const { keeper } = observerOf(w);
    const readback = (await keeper.observe(input))!;
    const witness = (await keeper.observation(input))!;
    return { w, witness, binding: { issuer, observerId, sequence, receiptDigest: issuerStatusReadbackDigest(readback) } };
  }
  it('an observer on the issuer chain is not an installation, here or in the enrolment', async () => {
    const { w, witness, binding } = await signed();
    const same = 'eip155:3432073:' + observerAddress;
    await expect(verifyAsVault({ ...vault(w), observerId: same }, { ...binding, observerId: same }, witness)).rejects.toThrow('invalid_observer_installation');
    expect(() => parseEnrolment([w.row], same)).toThrow('observer_unconfigured');
    expect(() => parseEnrolment([w.row], 'eip155:' + COMMONS + ':' + issuerAddress)).toThrow('observer_unconfigured');
    expect(parseEnrolment([w.row], observerId).get(issuer)).toEqual(w.row);
  });
  it('an account with no code, or a 7702 designator, is not a contract account', async () => {
    const { w, witness, binding } = await signed();
    expect(await verifyAsVault(vault(w, commons(w, { code: '0x' })), binding, witness)).toBeNull();
    expect(await verifyAsVault(vault(w, commons(w, { code: ('0xef0100' + 'aa'.repeat(20)) as Hex })), binding, witness)).toBeNull();
    expect(await verifyAsVault(vault(w, commons(w, { chainId: 1 })), binding, witness)).toBeNull();
  });
  it('a witness is refused once its window has passed, and a finalized block older than 300 s is refused', async () => {
    const { w, witness, binding } = await signed();
    w.state.ms = witness.freshUntilMs - 1;
    expect(await verifyAsVault(vault(w), binding, witness)).not.toBeNull();
    w.state.ms = witness.freshUntilMs;
    expect(await verifyAsVault(vault(w), binding, witness)).toBeNull();
    w.state.ms = witness.observedAtMs + 1000;
    expect(await verifyAsVault(vault(w, commons(w, { ageMs: 300_000 })), binding, witness)).toBeNull();
    expect(witness.freshUntilMs - witness.observedAtMs).toBeLessThanOrEqual(300_000);
  });
  it('the signature covers every member of the body and only a custodian signs', async () => {
    const { w, witness, binding } = await signed();
    expect(await verifyAsVault(vault(w), { ...binding, sequence: sequence + 1 }, { ...witness, sequence: sequence + 1 })).toBeNull();
    expect(await verifyAsVault(vault(w), binding, { ...witness, freshUntilMs: witness.freshUntilMs - 1 })).toBeNull();
    expect(await verifyAsVault(vault(w), binding, { ...witness, extra: 1 })).toBeNull();
    expect(await verifyAsVault(vault(w, commons(w, { custodians: [privateKeyToAccount(('0x' + '77'.repeat(32)) as Hex).address] })), binding, witness)).toBeNull();
  });
  it('a signature by any other key never leaves the observer', async () => {
    const w = await world();
    const { keeper, counts } = observerOf(w);
    w.state.signerKey = privateKeyToAccount(('0x' + '77'.repeat(32)) as Hex);
    expect(await keeper.observation(input)).toBeNull();
    // The reading is kept; only the signature is asked for again.
    w.state.signerKey = w.observerCustodian;
    expect(await keeper.observation(input)).not.toBeNull();
    expect(counts).toEqual({ reads: 1, signs: 2 });
  });
});

describe('negative twins of the read: any mismatch answers nothing', () => {
  async function refused(change: (w: World) => void | Promise<void>, expectRequests?: number) {
    const w = await world();
    await change(w);
    const { read } = observerOf(w);
    expect(await read()).toBeNull();
    if (expectRequests !== undefined) expect(w.requests).toHaveLength(expectRequests);
    return w;
  }
  const other = keccak256(toBytes('commitment-10')) as Hex32;

  it('the control: the unchanged world is observed', async () => {
    const w = await world();
    expect(await observerOf(w).read()).not.toBeNull();
  });
  it('a commitment that is not the one on chain is refused before any document is fetched', async () => {
    await refused((w) => { w.state.commitmentAt = () => other; }, 0);
  });
  it('a commitment that changed during the read', async () => {
    // Asked twice per view (final block, latest). The second view sees another value.
    await refused((w) => { w.state.commitmentAt = (asked) => (asked <= 2 ? commitment : other); }, 7);
  });
  it('a newer commitment waiting at the latest block', async () => {
    await refused((w) => { w.state.commitmentAt = (_asked, block) => (block === 'latest' ? other : commitment); }, 0);
  });
  it('a revision that differs when it is read again', async () => {
    await refused(async (w) => {
      const next = await w.revisionOf(sequence);
      w.state.onHomeRead = (url, count) => {
        if (url === w.revisionUrl && count === 2) w.routes.set(url, { ...w.routes.get(url)!, body: next + ' ' });
      };
    }, 7);
  });
  it('a revision for another sequence than the one supplied', async () => {
    await refused(async (w) => { w.routes.set(w.revisionUrl, { ...w.routes.get(w.revisionUrl)!, body: await w.revisionOf(sequence + 1) }); });
  });
  it('a redirect is not followed and not accepted, on any of the five documents', async () => {
    for (const pick of [(w: World) => w.didUrl, (w: World) => w.revisionUrl, (w: World) => w.lists.token.url, (w: World) => w.lists.revocation.url]) {
      const w = await refused((w) => {
        const url = pick(w);
        // The target would serve the genuine bytes. It is never asked.
        w.routes.set(home + '/moved', w.routes.get(url)!);
        w.routes.set(url, { media: '', body: '', status: 302, location: home + '/moved' });
      });
      expect(w.requests.some((r) => r.url === home + '/moved')).toBe(false);
      expect(w.requests.every((r) => r.init.redirect === 'manual')).toBe(true);
    }
  });
  it('a list signed by another key', async () => {
    const stranger = await world();
    await refused(async (w) => {
      const forged = await stranger.bitstring('revocation');
      w.routes.set(w.lists.revocation.url, { media: 'application/vc+jwt', body: forged.body });
    });
    await refused(async (w) => { w.routes.set(w.lists.token.url, { media: 'application/statuslist+jwt', body: await stranger.token() }); });
  });
  it('a head the finality service does not prove', async () => {
    await refused((w) => { w.state.finalityAnswer = null; }, 0);
    await refused((w) => { w.state.finalityAnswer = { ...w.head(), epoch: 'ep_other' }; }, 0);
    await refused((w) => { w.state.finalityAnswer = { ...w.head(), extra: 1 }; }, 0);
    // A block the gateway does not serve under that hash.
    await refused((w) => { w.state.finalityAnswer = { ...w.head(), hash: keccak256(toBytes('fork')) }; }, 0);
    // A proved block older than five minutes: an idle chain cannot be observed.
    await refused((w) => { w.state.ms += 300_000; }, 0);
  });
  it('an issuer that is not a contract account, and a facet whose anchor is revoked', async () => {
    await refused((w) => { w.state.issuerCode = '0x'; }, 0);
    await refused((w) => { w.state.issuerCode = ('0xef0100' + 'aa'.repeat(20)) as Hex; }, 0);
    await refused((w) => { w.state.contentRevoked = true; }, 0);
  });
  it('a facet the issuer account did not sign, and a list key that is not the facet on chain', async () => {
    const stranger = await world();
    await refused((w) => { w.row.facets[0]!.document.signature = stranger.row.facets[0]!.document.signature; }, 0);
    // The enrolment names another P-256 key for the token list than the one the anchor commits to.
    await refused((w) => { w.row.facets[1]!.document.facet.publicKeyJwk = stranger.row.facets[1]!.document.facet.publicKeyJwk; }, 0);
  });
  it('only the enrolled origin is ever asked', async () => {
    const read = publicRead(home, async () => new Response('x'));
    const init = { redirect: 'error', credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(1000) } as const;
    await expect(read('https://elsewhere.example.invalid/status/revision', init)).rejects.toThrow('not_the_public_origin');
    await expect(read(home + '.evil.example/status/revision', init)).rejects.toThrow('not_the_public_origin');
    await expect(read(home + '/status/revision', { ...init, redirect: 'follow' } as never)).rejects.toThrow('not_the_public_origin');
  });
});

describe('the keeper', () => {
  it('keeps a witness for 110 seconds, then reads and signs again', async () => {
    const w = await world();
    const { keeper, counts } = observerOf(w);
    const first = (await keeper.observation(input))!;
    expect(counts).toEqual({ reads: 1, signs: 1 });

    w.advance(KEEP_MS);
    expect(await keeper.observation(input)).toEqual(first);
    expect(counts).toEqual({ reads: 1, signs: 1 });
    // Still verifiable by the vault at the moment it is last served from the kept copy.
    const binding = { issuer, observerId, sequence, receiptDigest: first.receiptDigest };
    expect(await verifyAsVault(vault(w), binding, first)).not.toBeNull();

    w.advance(1);
    const second = (await keeper.observation(input))!;
    expect(counts).toEqual({ reads: 2, signs: 2 });
    expect(second.observedAtMs).toBe(first.observedAtMs + KEEP_MS + 1);
    expect(second.receiptDigest).not.toBe(first.receiptDigest);
    expect(second.signature).not.toBe(first.signature);
    expect(await verifyAsVault(vault(w), { ...binding, receiptDigest: second.receiptDigest }, second)).not.toBeNull();
  });
  it('gives a clock that asks every 120 s a new reading each time, the same one to its retry, with two minutes of overlap (Ring 0 spec 466 L2)', async () => {
    const w = await world();
    const { keeper, counts } = observerOf(w);
    let before: { observedAtMs: number; freshUntilMs: number } | null = null;
    for (let tick = 1; tick <= 30; tick++) {
      const readback = await keeper.observe(input);
      const witness = (await keeper.observation(input))!;
      expect(witness).not.toBe(LIMITED);
      expect(witness.receiptDigest).toBe(issuerStatusReadbackDigest(readback));
      expect(counts).toEqual({ reads: tick, signs: tick });
      // The reading before this one is still valid for at least 130 s more.
      if (before) expect(before.freshUntilMs - witness.observedAtMs).toBeGreaterThanOrEqual(130_000);
      before = witness;
      // The confirmation run again 12 s and 60 s later: the same reading, no new read, no new signature.
      for (const later of [12_000, 48_000]) {
        w.advance(later);
        expect(await keeper.observe(input)).toEqual(readback);
        expect(await keeper.observation(input)).toEqual(witness);
      }
      expect(counts).toEqual({ reads: tick, signs: tick });
      w.advance(60_000);
    }
  });
  it('one reading serves both calls for 110 seconds: repeated outside calls get the identical readback and witness', async () => {
    const w = await world();
    const { keeper, counts } = observerOf(w);
    const readback = await keeper.observe(input);
    const witness = (await keeper.observation(input))!;
    expect(witness.receiptDigest).toBe(issuerStatusReadbackDigest(readback));
    for (const step of [1, 39_000, 41_000, 29_999]) {
      w.advance(step);
      for (let i = 0; i < 5; i++) {
        expect(await keeper.observe(input)).toEqual(readback);
        expect(await keeper.observation(input)).toEqual(witness);
      }
    }
    // Exactly 110 seconds old, after forty outside calls: still the one read and the one signature.
    expect(w.now() - readback!.observedAtMs).toBe(KEEP_MS);
    expect(counts).toEqual({ reads: 1, signs: 1 });
    // Past 110 seconds either call reads again, once, and the witness is of that same new reading.
    w.advance(1);
    const [next, again] = await Promise.all([keeper.observe(input), keeper.observe(input)]);
    expect(again).toEqual(next);
    expect(next).not.toEqual(readback);
    const signed = (await keeper.observation(input))!;
    expect(signed.receiptDigest).toBe(issuerStatusReadbackDigest(next));
    expect(counts).toEqual({ reads: 2, signs: 2 });
  });
  it('a stale or wrong commitment does not evict the current reading', async () => {
    const w = await world();
    const { keeper, counts, stored } = observerOf(w);
    const readback = await keeper.observe(input);
    const witness = await keeper.observation(input);
    const junk = [
      { ...input, commitment: keccak256(toBytes('commitment-8')) as Hex32 },
      { ...input, sequence: sequence + 1, commitment: keccak256(toBytes('invented')) as Hex32 },
      { ...input, sequence: sequence + 1 },
      { ...input, sequence: sequence - 1 },
    ];
    for (const question of junk) {
      expect(await keeper.observe(question)).toBeNull();
      expect(await keeper.observation(question)).toBeNull();
    }
    // Each junk question was read once and refused by the chain or the signed revision; nothing was signed for it.
    expect(counts).toEqual({ reads: 1 + junk.length, signs: 1 });
    expect(await keeper.observe(input)).toEqual(readback);
    expect(await keeper.observation(input)).toEqual(witness);
    expect(stored()).toMatchObject({ sequence, commitment, readback, witness });
  });
  it('a commitment the chain now shows supersedes the kept reading', async () => {
    const w = await world();
    const { keeper, stored } = observerOf(w);
    await keeper.observation(input);
    const next = keccak256(toBytes('commitment-10')) as Hex32;
    w.state.commitmentAt = () => next;
    w.routes.set(w.revisionUrl, { ...w.routes.get(w.revisionUrl)!, body: await w.revisionOf(sequence + 1) });
    w.advance(1000);
    const superseding = { issuer, sequence: sequence + 1, commitment: next };
    expect(await keeper.observe(superseding)).toMatchObject({ sequence: sequence + 1 });
    expect(stored()).toMatchObject({ sequence: sequence + 1, commitment: next });
    // The earlier publication is no longer the issuer's on chain. It is not served again.
    w.advance(KEEP_MS + 1);
    expect(await keeper.observe(input)).toBeNull();
  });
  it('junk cannot make it read or sign past the budget, and kept answers stay free', async () => {
    const w = await world();
    const { keeper, raw, counts } = observerOf(w);
    const readback = await keeper.observe(input);
    const witness = await keeper.observation(input);
    const junk = (n: number) => ({ ...input, commitment: keccak256(toBytes('junk-' + n)) as Hex32 });
    let limited = 0;
    for (let n = 0; n < BUDGET * 2; n++) if (await raw.observation(junk(n)) === LIMITED) limited++;
    // One read and one signature were spent on the real question; the rest of the window went to junk reads.
    expect(counts).toEqual({ reads: BUDGET - 1, signs: 1 });
    expect(limited).toBe(BUDGET + 2);
    expect(await keeper.observe(input)).toEqual(readback);
    expect(await keeper.observation(input)).toEqual(witness);
    w.advance(BUDGET_WINDOW_MS);
    expect(await keeper.observe(junk(1000))).toBeNull();
  });
  it('shares one read among concurrent callers and survives a restart from the kept copy', async () => {
    const w = await world();
    const a = observerOf(w);
    const [r1, r2, w1, w2] = await Promise.all([a.keeper.observe(input), a.keeper.observe(input), a.keeper.observation(input), a.keeper.observation(input)]);
    expect(a.counts).toEqual({ reads: 1, signs: 1 });
    expect(r1).toEqual(r2);
    expect(w1).toEqual(w2);
    const kept = a.stored()!;
    expect(Object.keys(kept).sort()).toEqual(['commitment', 'readback', 'sequence', 'witness']);
    const restarted = createKeeper({ now: w.now, read: async () => null, sign: async () => null, load: async () => kept, save: async () => {} });
    expect(await restarted.observation(input)).toEqual(w1);
  });
  it('waits after a failed read before asking the same question again', async () => {
    const w = await world();
    const { keeper, counts } = observerOf(w);
    w.state.finalityAnswer = null;
    expect(await keeper.observe(input)).toBeNull();
    w.state.finalityAnswer = undefined;
    expect(await keeper.observation(input)).toBeNull();
    expect(counts.reads).toBe(1);
    w.advance(RETRY_AFTER_MS);
    expect(await keeper.observe(input)).not.toBeNull();
    expect(counts.reads).toBe(2);
  });
  it('a question about an older sequence never replaces the kept reading', async () => {
    const w = await world();
    const { keeper, stored } = observerOf(w);
    await keeper.observe(input);
    expect(await keeper.observe({ ...input, sequence: sequence - 1 })).toBeNull();
    expect(stored()!.sequence).toBe(sequence);
  });
});

describe('the request and the settings', () => {
  it('takes exactly issuer, sequence and commitment', () => {
    expect(parseObserveInput(input)).toEqual(input);
    const getter = { issuer, commitment };
    Object.defineProperty(getter, 'sequence', { get: () => sequence, enumerable: true });
    for (const bad of [
      null, [], 'x', getter, { issuer, sequence }, { ...input, count: 3 }, { ...input, inventoryDigest: commitment },
      { ...input, head: { issuer, sequence, count: 3, inventoryDigest: commitment } },
      { ...input, sequence: 0 }, { ...input, sequence: '9' }, { ...input, sequence: 1.5 },
      { ...input, commitment: '0x' + '0'.repeat(64) }, { ...input, commitment: commitment.toUpperCase() }, { ...input, commitment: commitment.slice(0, 40) },
      { ...input, issuer: issuerAddress }, { ...input, issuer: 'eip155:3432073:0x' + 'AB'.repeat(20) }, { ...input, issuer: 'eip155:0:' + issuerAddress },
      Object.assign(Object.create({ issuer }), { sequence, commitment }),
    ]) expect(parseObserveInput(bad)).toBeNull();
  });
  it('refuses a malformed enrolment whole', async () => {
    const w = await world();
    const row = () => structuredClone(w.row) as never as Record<string, any>;
    const cases: ((r: Record<string, any>) => void)[] = [
      (r) => { r.home = 'http://home.example.invalid'; }, (r) => { r.home = home + '/'; }, (r) => { r.home = 'https://user@home.example.invalid'; },
      (r) => { r.facets.pop(); }, (r) => { r.facets[1] = r.facets[0]; }, (r) => { r.facets[0].document.facet.subjectAgent = observerAddress; },
      (r) => { r.revisionKey.publicKeyJwk = r.facets[0].document.facet.publicKeyJwk; },
      (r) => { r.revisionKey.publicKeyJwk.d = 'secret'; },
      (r) => { r.chain.finality = { url: finalityUrl, binding: 'TOWN' }; }, (r) => { r.chain.finality = { url: 'https://finality.example.invalid/other' }; },
      (r) => { r.chain.finality = { binding: 'lowercase' }; }, (r) => { r.chain.rpc = rpcUrl + '?key=1'; }, (r) => { r.chain.rpcSecret = 'has space'; },
      (r) => { r.chain.resolver = r.chain.attestationRegistry; }, (r) => { r.extra = 1; }, (r) => { delete r.chain.predicate; },
    ];
    for (const change of cases) {
      const r = row();
      change(r);
      expect(() => parseEnrolment([r], observerId)).toThrow('observer_unconfigured');
    }
    expect(() => parseEnrolment([row(), row()], observerId)).toThrow('observer_unconfigured');
    expect(() => parseObserverPins({ ...w.pins, custodian: observerAddress })).toThrow('observer_unconfigured');
    expect(() => parseObserverPins({ ...w.pins, privateKey: '0x' })).toThrow('observer_unconfigured');
    expect(parseObserverPins(JSON.stringify(w.pins))).toEqual(w.pins);
  });
});

describe('the Worker', () => {
  async function deployed(finality: 'url' | 'binding' = 'url') {
    const w = await world();
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(w.state.ms);
    const asked: string[] = [];
    vi.stubGlobal('fetch', async (target: RequestInfo | URL, init?: RequestInit) => {
      const url = target instanceof Request ? target.url : String(target);
      asked.push(url);
      if (url.startsWith(home + '/')) return w.homeFetch(url, init!);
      if (url === finalityUrl) return Response.json(w.state.finalityAnswer === undefined ? w.head() : w.state.finalityAnswer);
      if (url === rpcUrl) {
        expect(init).toMatchObject({ method: 'POST', redirect: 'manual' });
        expect((init!.headers as Record<string, string>).authorization).toBe('Bearer read-token');
        const { id, method, params } = JSON.parse(init!.body as string);
        try { return Response.json({ jsonrpc: '2.0', id, result: await w.rpc(method, params) }); }
        catch { return Response.json({ jsonrpc: '2.0', id, error: { code: 3, message: 'execution reverted' } }); }
      }
      if (url.startsWith(kmsUrl + '/')) return w.kmsFetch(target, init);
      throw Error('unexpected request to ' + url);
    });
    const { default: Observer, IssuerWitness } = await import('../src/index.js');
    const logs: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((line: string) => { logs.push(line); });
    const objects = new Map<string, InstanceType<typeof IssuerWitness>>();
    const env: Record<string, unknown> = {
      OBSERVER: JSON.stringify(w.pins),
      OBSERVER_ENROLMENT: JSON.stringify([{ ...w.row, chain: {
        ...w.row.chain, rpcSecret: 'TOWN_RPC_TOKEN', finality: finality === 'url' ? { url: finalityUrl } : { binding: 'TOWN_QBFT' },
      } }]),
      TOWN_RPC_TOKEN: 'read-token', AKCS_TOKEN_OBSERVER_TEST: 'caller-token',
      ...(finality === 'binding' ? { TOWN_QBFT: w.finality } : {}),
    };
    env.WITNESSES = {
      idFromName: (name: string) => name,
      get(name: string) {
        let object = objects.get(name);
        if (!object) {
          const kept = new Map<string, unknown>();
          const ctx = { storage: { get: async (k: string) => kept.get(k), put: async (k: string, v: unknown) => { kept.set(k, structuredClone(v)); } } };
          objects.set(name, object = new IssuerWitness(ctx as never, env as never));
        }
        return object;
      },
    };
    const worker = new Observer({} as never, env as never);
    const post = (path: string, body: unknown, headers: Record<string, string> = { 'content-type': 'application/json' }) =>
      worker.fetch(new Request('https://observer.example.invalid' + path, { method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body) }));
    return { w, worker, post, asked, logs, objects, env };
  }

  it('reads an issuer from its own setting as from the table, and refuses one enrolled in both', async () => {
    const one = await deployed(), row = JSON.stringify(JSON.parse(one.env.OBSERVER_ENROLMENT as string)[0]);
    Object.assign(one.env, { OBSERVER_ENROLMENT: '[]', OBSERVER_ISSUER_TOWN: row });
    expect((await one.post('/v1/observe', input)).status).toBe(200);
    const twice = await deployed();
    twice.env.OBSERVER_ISSUER_TOWN = row;
    expect((await twice.post('/v1/observe', input)).status).not.toBe(200);
  });

  it('answers both calls over HTTP and as RPC methods, signing through the key service under PERSONAL_SIGN_DIGEST', async () => {
    const { w, worker, post, asked, logs } = await deployed();
    const observed = await post('/v1/observe', input);
    expect(observed.status).toBe(200);
    expect(observed.headers.get('content-type')).toBe('application/json');
    expect(observed.headers.get('cache-control')).toBe('no-store');
    const readback = await observed.json();
    expect(parseIssuerStatusReadback(readback, issuer)).toEqual(readback);
    // Reading alone never reaches the key service.
    expect(asked.some((url) => url.startsWith(kmsUrl))).toBe(false);

    const signed = await post('/v1/observation', input);
    expect(signed.status).toBe(200);
    const witness = await signed.json();
    expect(Object.keys(witness as object).sort()).toEqual(['freshUntilMs', 'issuer', 'observedAtMs', 'observerId', 'receiptDigest', 'sequence', 'signature', 'type']);
    expect(w.purposes).toEqual(['PERSONAL_SIGN_DIGEST']);
    const binding = { issuer, observerId, sequence, receiptDigest: issuerStatusReadbackDigest(readback) };
    expect(await verifyAsVault(vault(w), binding, witness)).not.toBeNull();

    // The service-binding methods answer the same kept records.
    expect(await worker.observe(input)).toEqual(readback);
    expect(await worker.observation(input)).toEqual(witness);
    expect(w.purposes).toHaveLength(1);

    // The log names the issuer, the sequence and the outcome, and nothing else.
    expect(logs.map((l) => JSON.parse(l))).toEqual([
      { observer: 'publication', issuer, sequence, outcome: 'observed' },
      { observer: 'publication', issuer, sequence, outcome: 'signed' },
    ]);
  });

  it('answers 404 with no body for an issuer that is not enrolled, without reading anything', async () => {
    const { post, asked, objects, logs, worker } = await deployed();
    const stranger = { ...input, issuer: 'eip155:3432073:0x' + 'ee'.repeat(20) };
    for (const path of ['/v1/observe', '/v1/observation']) {
      const response = await post(path, stranger);
      expect(response.status).toBe(404);
      expect(await response.text()).toBe('');
    }
    expect(await worker.observe(stranger)).toBeNull();
    expect(await worker.observation(stranger)).toBeNull();
    expect(asked).toEqual([]);
    expect(objects.size).toBe(0);
    expect(JSON.parse(logs[0]!)).toEqual({ observer: 'publication', issuer: stranger.issuer, sequence, outcome: 'not_enrolled' });
  });

  it('refuses anything that is not the exact request, and private fields with it', async () => {
    const { post, asked, worker } = await deployed();
    for (const body of [
      { ...input, count: 4 }, { ...input, inventoryDigest: commitment }, { issuer, sequence }, 'not json', '[]', JSON.stringify(input) + ' '.repeat(600),
    ]) expect((await post('/v1/observe', body)).status).toBe(404);
    expect((await post('/v1/observe', input, { 'content-type': 'text/plain' })).status).toBe(404);
    expect((await post('/v1/observe?x=1', input)).status).toBe(404);
    expect((await post('/v1/other', input)).status).toBe(404);
    expect((await worker.fetch(new Request('https://observer.example.invalid/v1/observe'))).status).toBe(405);
    expect(await worker.observe({ ...input, count: 4 })).toBeNull();
    expect(asked).toEqual([]);
  });

  it('answers 404 when the chain does not show the commitment, and when the key service signs with another key', async () => {
    const { w, post } = await deployed();
    expect((await post('/v1/observation', { ...input, commitment: keccak256(toBytes('unknown')) })).status).toBe(404);
    w.state.signerKey = privateKeyToAccount(('0x' + '77'.repeat(32)) as Hex);
    const response = await post('/v1/observation', input);
    expect(response.status).toBe(404);
    expect(await response.text()).toBe('');
  });

  it('reads the head from a bound finality service, and answers nothing when the binding is absent', async () => {
    const { post, asked } = await deployed('binding');
    expect((await post('/v1/observation', input)).status).toBe(200);
    expect(asked).not.toContain(finalityUrl);
    // The same row on a deployment that lacks the binding.
    const again = await deployed('binding');
    delete again.env.TOWN_QBFT;
    expect((await again.post('/v1/observe', input)).status).toBe(404);
  });

  it('answers 429 past the issuer budget while the kept reading is still served', async () => {
    const { post, worker } = await deployed();
    const kept = await (await post('/v1/observation', input)).json();
    const statuses: number[] = [];
    for (let n = 0; n < BUDGET + 4; n++) statuses.push((await post('/v1/observe', { ...input, commitment: keccak256(toBytes('junk-' + n)) })).status);
    expect(statuses.filter((s) => s === 404)).toHaveLength(BUDGET - 2);
    expect(statuses.filter((s) => s === 429)).toHaveLength(6);
    const limited = await post('/v1/observe', { ...input, commitment: keccak256(toBytes('more')) });
    expect(limited.status).toBe(429);
    expect(await limited.text()).toBe('');
    expect(await worker.observe({ ...input, commitment: keccak256(toBytes('more')) })).toBeNull();
    expect(await (await post('/v1/observation', input)).json()).toEqual(kept);
  });

  it('answers 404 when the finality service has no head', async () => {
    const { w, post, asked } = await deployed();
    w.state.finalityAnswer = null;
    expect((await post('/v1/observe', input)).status).toBe(404);
    expect(asked).toEqual([finalityUrl]);
  });
});
