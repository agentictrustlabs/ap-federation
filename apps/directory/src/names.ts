// THE FEDERATION'S NAMES — one namespace for towns and estates, first come, no permission.
//
// A name is FREE, HELD or TAKEN.
//   • Anyone may HOLD a free name for fourteen days with a key of their own (an `ap.name-hold.v1` they sign). A hold is
//     not extended: when it runs out the name is free again, and the same key may not hold it again for another
//     fourteen days, so nobody keeps a name by re-holding it.
//   • A name is TAKEN when what it names is BUILT: a town when its own key lists it in this directory; an estate when a
//     listed town's registry lists it (the town's build adds it there when it is done). Taken is for good: stopping a
//     town or an estate does not free its name — except that a town its own key DELISTS from this directory gives
//     its name back (releaseTown): the key that took it is the key that lets it go.
//   • The register's towns and estates (federation.yaml) are taken, and a few words are reserved.
// Nothing here grants anything. A name says which town or estate it is; what anyone may do is decided elsewhere.
import { fresh, signedBy } from './signed';
import { rootOwner, type RootEnv } from './chain';

export const HOLD_DAYS = 14;
/** New holds a day from one network address: keys cost nothing, so this is what keeps one sender from holding names in bulk. */
export const HOLDS_PER_DAY = 5;
const DAY = 86_400_000;
export const NAME_RE = /^[a-z][a-z0-9-]{0,38}[a-z0-9]$/;
export const RESERVED = new Set([
  'admin', 'api', 'agent', 'agents', 'directory', 'catalog', 'estate', 'estates', 'federation', 'foundation', 'help', 'home',
  'names', 'naming', 'root', 'support', 'system', 'town', 'towns', 'www', 'mail', 'security', 'status', 'test',
]);

export type Kind = 'town' | 'estate';
export interface NameRow {
  name: string;
  state: 'held' | 'taken';
  kind: Kind;
  /** For an estate: the town it is (or will be) in. */
  town?: string;
  /** The key that holds it, or for a taken town the key that listed it. */
  holder?: string;
  heldAt?: string;
  expires?: string;
  takenAt?: string;
  /** Where it was taken from: `directory` (a town's listing), `registry:<town>` (a town's estate list), `register`. */
  source?: string;
}
export interface NameStatus { name: string; state: 'free' | 'held' | 'taken' | 'invalid'; kind?: Kind; town?: string; holder?: string; expires?: string; takenAt?: string; source?: string; reason?: string; canHoldAgainAfter?: string }

export interface NamesEnv extends RootEnv { TOWNS: KVNamespace; HOLDS_PER_DAY?: string }

/** How many names one sender may hold a day: the deployment's HOLDS_PER_DAY setting, else HOLDS_PER_DAY. A setting,
 *  so the federation raises it while towns and estates are being built out without a code change. */
export function holdsPerDay(env: { HOLDS_PER_DAY?: string }): number {
  const n = Number(env.HOLDS_PER_DAY);
  return Number.isInteger(n) && n > 0 ? n : HOLDS_PER_DAY;
}
export interface Register { towns: Array<{ id: string }>; estates: Array<{ id: string; chainId?: number }> }

const key = (name: string) => 'name:' + name;
const cooldownKey = (name: string, holder: string) => `cooldown:${name}:${holder.toLowerCase()}`;

/** What a name is right now. */
export async function nameStatus(env: NamesEnv, reg: Register, name: string, now = Date.now()): Promise<NameStatus> {
  if (!NAME_RE.test(name)) return { name, state: 'invalid', reason: 'A name is 2–40 lowercase letters, numbers or dashes, starting with a letter and not ending with a dash.' };
  if (RESERVED.has(name)) return { name, state: 'taken', source: 'reserved', reason: `"${name}" is reserved.` };
  if (reg.towns.some((t) => t.id === name)) return { name, state: 'taken', kind: 'town', source: 'register' };
  if (reg.estates.some((e) => e.id === name)) return { name, state: 'taken', kind: 'estate', source: 'register' };
  const row = await env.TOWNS.get<NameRow>(key(name), 'json');
  if (row?.state === 'taken') return { name, state: 'taken', kind: row.kind, ...(row.town ? { town: row.town } : {}), ...(row.holder ? { holder: row.holder } : {}), takenAt: row.takenAt, source: row.source };
  // A town listed before names were kept here is taken all the same.
  const listed = await env.TOWNS.get<{ signer: string; listedAt: string }>('town:' + name, 'json');
  if (listed) return { name, state: 'taken', kind: 'town', holder: listed.signer, takenAt: listed.listedAt, source: 'directory' };
  // Registered at the federation's naming root: taken, whoever registered it (the chain is the record).
  for (const root of ['town', 'estate'] as const) {
    const owner = await rootOwner(env, name, root);
    if (owner) return { name, state: 'taken', kind: root, holder: owner.toLowerCase(), source: 'root-chain' };
  }
  if (row?.state === 'held' && Date.parse(row.expires ?? '') > now) return { name, state: 'held', kind: row.kind, ...(row.town ? { town: row.town } : {}), holder: row.holder, expires: row.expires };
  return { name, state: 'free' };
}

/** A signed hold, checked and recorded. 201 when held now, 200 when this key already holds it (not extended). */
export async function holdName(env: NamesEnv, reg: Register, name: string, body: any, sites: string[], now = Date.now(), from = ''): Promise<{ status: number; body: NameStatus | { error: string } }> {
  const { hold, signature, signer } = body ?? {};
  if (hold?.type !== 'ap.name-hold.v1' || hold.name !== name) return { status: 400, body: { error: `not a hold on "${name}"` } };
  if (hold.kind !== 'town' && hold.kind !== 'estate') return { status: 400, body: { error: 'kind: town or estate' } };
  if (hold.kind === 'estate' && !NAME_RE.test(String(hold.town ?? ''))) return { status: 400, body: { error: 'an estate is held in a town: give its id as town' } };
  if (hold.kind === 'town' && hold.town !== undefined) return { status: 400, body: { error: 'a town is in no town' } };
  if (!sites.includes(hold.site)) return { status: 400, body: { error: `the hold is for ${hold.site}, not this directory (${sites[0]})` } };
  if (!fresh(hold.at, now)) return { status: 400, body: { error: 'the hold is stale: sign it again' } };
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(signer)) || !signedBy(hold, signature, signer)) return { status: 401, body: { error: `the hold is not signed by ${signer}` } };
  const holder = String(signer).toLowerCase();
  const s = await nameStatus(env, reg, name, now);
  if (s.state === 'invalid' || s.state === 'taken') return { status: 409, body: { ...s, reason: s.reason ?? `"${name}" is taken.` } };
  if (s.state === 'held') {
    if (s.holder === holder && s.kind === hold.kind && (s.town ?? null) === (hold.town ?? null)) return { status: 200, body: s };
    return { status: 409, body: { ...s, reason: `"${name}" is held until ${s.expires}.` } };
  }
  const cool = await env.TOWNS.get(cooldownKey(name, holder));
  if (cool) return { status: 409, body: { name, state: 'free', canHoldAgainAfter: cool, reason: `This key held "${name}" and let it run out; it may hold it again after ${cool}.` } };
  if (from) {
    const day = new Date(now).toISOString().slice(0, 10);
    const rk = `rate:${day}:${from}`;
    const n = Number((await env.TOWNS.get(rk)) ?? 0);
    const limit = holdsPerDay(env);
    if (n >= limit) return { status: 429, body: { error: `${limit} names have been held from here today; hold another tomorrow (UTC).` } };
    await env.TOWNS.put(rk, String(n + 1), { expiration: Math.ceil(now / 1000) + 2 * 86_400 });
  }
  const expires = new Date(now + HOLD_DAYS * DAY);
  const row: NameRow = { name, state: 'held', kind: hold.kind, ...(hold.kind === 'estate' ? { town: hold.town } : {}), holder, heldAt: new Date(now).toISOString(), expires: expires.toISOString() };
  // The row goes when the hold runs out; the cooldown a fortnight after that.
  await env.TOWNS.put(key(name), JSON.stringify(row), { expiration: Math.ceil(expires.getTime() / 1000) + 60 });
  const coolUntil = new Date(expires.getTime() + HOLD_DAYS * DAY).toISOString();
  await env.TOWNS.put(cooldownKey(name, holder), coolUntil, { expiration: Math.ceil(Date.parse(coolUntil) / 1000) });
  return { status: 201, body: { name, state: 'held', kind: row.kind, ...(row.town ? { town: row.town } : {}), holder, expires: row.expires } };
}

/** May this key list a town under `name`? Free, or held by this key as a town, or already its own town. */
export async function mayListTown(env: NamesEnv, reg: Register, name: string, signer: string, now = Date.now()): Promise<string | null> {
  const s = await nameStatus(env, reg, name, now);
  const me = signer.toLowerCase();
  if (s.state === 'invalid') return s.reason!;
  if (s.state === 'free') return null;
  if (s.kind === 'town' && s.holder === me) return null;
  if (s.state === 'held') return `"${name}" is held${s.kind === 'estate' ? ` for an estate in ${s.town}` : ''} by ${s.holder} until ${s.expires}.`;
  return `"${name}" is taken${s.kind ? ` by ${s.kind === 'town' ? 'a town' : `an estate${s.town ? ` in ${s.town}` : ''}`}` : ''}.`;
}

export async function takeTown(env: NamesEnv, name: string, signer: string, now = Date.now()): Promise<void> {
  const row: NameRow = { name, state: 'taken', kind: 'town', holder: signer.toLowerCase(), takenAt: new Date(now).toISOString(), source: 'directory' };
  await env.TOWNS.put(key(name), JSON.stringify(row));
}

/** A town its own key delisted: the name its listing took is free again, if that key is the one that took it. */
export async function releaseTown(env: NamesEnv, name: string, signer: string): Promise<boolean> {
  const row = await env.TOWNS.get<NameRow>(key(name), 'json');
  if (!row || row.state !== 'taken' || row.kind !== 'town' || row.holder !== signer.toLowerCase()) return false;
  await env.TOWNS.delete(key(name));
  return true;
}

/**
 * An estate a town lists is built: its name is taken, in that town — unless the name is already another's (taken, or
 * held for something else), which is reported, not overwritten. Returns what happened.
 */
export async function takeEstate(env: NamesEnv, reg: Register, name: string, town: string, now = Date.now()): Promise<'taken' | 'already' | 'conflict' | 'invalid'> {
  const s = await nameStatus(env, reg, name, now);
  if (s.state === 'invalid') return 'invalid';
  if (s.state === 'taken') return s.kind === 'estate' && (s.town === town || s.source === 'register') ? 'already' : 'conflict';
  if (s.state === 'held' && !(s.kind === 'estate' && s.town === town)) return 'conflict';
  const row: NameRow = { name, state: 'taken', kind: 'estate', town, ...(s.holder ? { holder: s.holder } : {}), takenAt: new Date(now).toISOString(), source: `registry:${town}` };
  await env.TOWNS.put(key(name), JSON.stringify(row));
  return 'taken';
}
