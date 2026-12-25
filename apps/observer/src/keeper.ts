// Spec 465 §6.2.1. One issuer's last reading, kept for the minutes it is
// useful. This is a serving-plane cache: it holds public digests and the
// observer's own signature, and losing it costs one more read.
//
// `observation` answers the kept witness while its readback is younger than
// WITNESS_KEEP_MS (four minutes) and reads and signs again after that.
// `observe` reads again once the kept readback is older than OBSERVE_KEEP_MS
// (one minute), so an issuer that asks on its schedule gets a new reading each
// time, and callers that arrive together share one. A witness always
// acknowledges the readback `observe` last answered: a caller who asks for the
// readback and then, within seconds, for its witness gets the same reading.
import type { IssuerPublicationWitnessV1, IssuerStatusReadbackV1 } from '@agenticprimitives/verifiable-credentials';
import type { ObserveInput } from './observe.js';

export const WITNESS_KEEP_MS = 240_000;
export const OBSERVE_KEEP_MS = 60_000;
/** After a failed read of one (sequence, commitment), the same question is refused for this long. */
export const RETRY_AFTER_MS = 20_000;
/** Different questions about one issuer that may be read at once, and failed ones remembered. */
export const MAX_READS = 2;
export const MAX_FAILED = 32;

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
  const key = (i: ObserveInput) => i.sequence + ':' + i.commitment;
  const current = (i: ObserveInput, keepMs: number) => {
    const age = kept ? now() - kept.readback.observedAtMs : NaN;
    return kept && kept.sequence === i.sequence && kept.commitment === i.commitment && age >= 0 && age <= keepMs ? kept : null;
  };

  // One read per question at a time. Callers that arrive during it share it.
  function fresh(input: ObserveInput): Promise<Kept | null> {
    const k = key(input);
    const running = reading.get(k);
    if (running) return running;
    const at = now();
    for (const [name, until] of failed) if (until <= at) failed.delete(name);
    if (failed.has(k) || reading.size >= MAX_READS || failed.size >= MAX_FAILED) {
      ports.trace?.(input.sequence, 'waiting');
      return Promise.resolve(null);
    }
    const mine = (async () => {
      let readback: IssuerStatusReadbackV1 | null = null;
      try { readback = await ports.read(input); } catch { readback = null; }
      if (!readback) {
        failed.set(k, now() + RETRY_AFTER_MS);
        ports.trace?.(input.sequence, 'not_observed');
        return null;
      }
      // A reading never replaces a newer one of a later sequence.
      if (kept && kept.sequence > input.sequence) return { sequence: input.sequence, commitment: input.commitment, readback };
      const next: Kept = { sequence: input.sequence, commitment: input.commitment, readback };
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
    async observe(input: ObserveInput): Promise<IssuerStatusReadbackV1 | null> {
      await ready();
      return (current(input, OBSERVE_KEEP_MS) ?? await fresh(input))?.readback ?? null;
    },
    async observation(input: ObserveInput): Promise<IssuerPublicationWitnessV1 | null> {
      await ready();
      const entry = current(input, WITNESS_KEEP_MS) ?? await fresh(input);
      if (!entry) return null;
      if (entry.witness) return entry.witness;
      // One signature per reading. A reading that could not be signed is not kept as signed and is not re-read.
      const k = entry.readback.observedAtMs + ':' + key(input);
      let run = signing.get(k);
      if (!run) {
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
