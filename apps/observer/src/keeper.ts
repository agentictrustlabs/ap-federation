// Spec 465 §6.2.1, Ring 0 spec 466 L2. One issuer's current reading, kept for
// 110 seconds. This is a serving-plane cache: it holds public digests and the
// observer's own signature, and losing it costs one more read.
//
// ONE READING SERVES BOTH CALLS. `observe` answers the kept readback and
// `observation` answers the witness signed over that same readback, until the
// reading is KEEP_MS (110 seconds) old. Only then does either call read
// again, once, whoever asks. So inside 110 seconds every caller gets the same
// `receiptDigest`, and no caller can change what an issuer has confirmed.
//
// A question about another (sequence, commitment) replaces the kept reading
// only if its own read succeeds, and a read succeeds only when that commitment
// is the issuer's at the proved block. A stale or invented commitment reads
// nothing and evicts nothing.
//
// Starting a read or a signature spends from a small budget per issuer. Kept
// answers are free. Past the budget the answer is `LIMITED`.
import type { IssuerPublicationWitnessV1, IssuerStatusReadbackV1 } from '@agenticprimitives/verifiable-credentials';
import type { ObserveInput } from './observe.js';

/**
 * How long one reading serves both calls: less than one period of an issuer's clock (120 s). So every scheduled
 * question gets a new reading, and a question repeated inside the period (the issuer's retry of a confirmation
 * that stopped) gets the same one. A witness is valid 300 s from its read, so consecutive readings overlap by about
 * 130 s and an issuer that misses one period still holds a valid witness when the next reading appears. At three
 * minutes a new reading came only every second period, the overlap was 10 to 30 s, and one missed confirmation left
 * the issuer with nothing valid (Ring 0 spec 466 §3.1).
 */
export const KEEP_MS = 110_000;
/** After a failed read of one (sequence, commitment), the same question is refused for this long. */
export const RETRY_AFTER_MS = 20_000;
/** Different questions about one issuer that may be read at once, and failed ones remembered. */
export const MAX_READS = 2;
export const MAX_FAILED = 32;
/** Reads and signatures one issuer's object will start in one window. A schedule needs one of each per two minutes,
 *  and a read that failed is asked again no sooner than RETRY_AFTER_MS: four in a minute at the very most. */
export const BUDGET = 30;
export const BUDGET_WINDOW_MS = 60_000;

export const LIMITED = 'limited' as const;
export type Limited = typeof LIMITED;

export interface Kept {
  sequence: number;
  commitment: string;
  readback: IssuerStatusReadbackV1;
  witness?: IssuerPublicationWitnessV1;
}
export interface KeeperPorts {
  now(): number;
  read(input: ObserveInput): Promise<IssuerStatusReadbackV1 | null>;
  sign(readback: IssuerStatusReadbackV1): Promise<IssuerPublicationWitnessV1 | null>;
  load(): Promise<Kept | undefined>;
  save(kept: Kept): Promise<void>;
  /** Issuer, sequence and outcome. Nothing else is ever logged. */
  trace?(sequence: number, outcome: string): void;
}

export function createKeeper(ports: KeeperPorts) {
  const { now } = ports;
  let kept: Kept | undefined;
  let loaded: Promise<void> | undefined;
  const reading = new Map<string, Promise<Kept | null>>();
  const signing = new Map<string, Promise<IssuerPublicationWitnessV1 | null>>();
  const failed = new Map<string, number>();
  let windowStart = 0, spent = 0;
  const key = (i: ObserveInput) => i.sequence + ':' + i.commitment;
  const current = (i: ObserveInput) => {
    const age = kept ? now() - kept.readback.observedAtMs : NaN;
    return kept && kept.sequence === i.sequence && kept.commitment === i.commitment && age >= 0 && age <= KEEP_MS ? kept : null;
  };
  function spend(sequence: number): boolean {
    const at = now();
    if (at - windowStart >= BUDGET_WINDOW_MS || at < windowStart) { windowStart = at; spent = 0; }
    if (spent >= BUDGET) { ports.trace?.(sequence, 'limited'); return false; }
    spent++;
    return true;
  }

  // One read per question at a time. Callers that arrive during it share it.
  function fresh(input: ObserveInput): Promise<Kept | null | Limited> {
    const k = key(input);
    const running = reading.get(k);
    if (running) return running;
    const at = now();
    for (const [name, until] of failed) if (until <= at) failed.delete(name);
    if (failed.has(k) || reading.size >= MAX_READS || failed.size >= MAX_FAILED) {
      ports.trace?.(input.sequence, 'waiting');
      return Promise.resolve(null);
    }
    if (!spend(input.sequence)) return Promise.resolve(LIMITED);
    const mine = (async () => {
      let readback: IssuerStatusReadbackV1 | null = null;
      try { readback = await ports.read(input); } catch { readback = null; }
      if (!readback) {
        failed.set(k, now() + RETRY_AFTER_MS);
        ports.trace?.(input.sequence, 'not_observed');
        return null;
      }
      const next: Kept = { sequence: input.sequence, commitment: input.commitment, readback };
      // The read proved this commitment is the issuer's on chain. It replaces the kept reading, except that a
      // reading of an earlier sequence never replaces a later one.
      if (kept && kept.sequence > input.sequence) return next;
      kept = next;
      await ports.save(next).catch(() => undefined);
      ports.trace?.(input.sequence, 'observed');
      return next;
    })();
    reading.set(k, mine);
    const clear = () => { if (reading.get(k) === mine) reading.delete(k); };
    mine.then(clear, clear);
    return mine;
  }

  async function ready() {
    loaded ??= ports.load().then((value) => { kept ??= value; }, () => undefined);
    await loaded;
  }

  return {
    async observe(input: ObserveInput): Promise<IssuerStatusReadbackV1 | null | Limited> {
      await ready();
      const entry = current(input) ?? await fresh(input);
      return entry === LIMITED ? LIMITED : entry?.readback ?? null;
    },
    async observation(input: ObserveInput): Promise<IssuerPublicationWitnessV1 | null | Limited> {
      await ready();
      const entry = current(input) ?? await fresh(input);
      if (!entry || entry === LIMITED) return entry;
      if (entry.witness) return entry.witness;
      // One signature per reading. A reading that could not be signed is not kept as signed and is not re-read.
      const k = entry.readback.observedAtMs + ':' + key(input);
      let run = signing.get(k);
      if (!run) {
        if (!spend(input.sequence)) return LIMITED;
        run = (async () => {
          let witness: IssuerPublicationWitnessV1 | null = null;
          try { witness = await ports.sign(entry.readback); } catch { witness = null; }
          if (!witness) { ports.trace?.(input.sequence, 'not_signed'); return null; }
          entry.witness = witness;
          if (kept === entry) await ports.save(entry).catch(() => undefined);
          ports.trace?.(input.sequence, 'signed');
          return witness;
        })();
        signing.set(k, run);
        const mine = run;
        const clear = () => { if (signing.get(k) === mine) signing.delete(k); };
        mine.then(clear, clear);
      }
      return run;
    },
  };
}
