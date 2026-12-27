// THE FEDERATION'S GROUND, DRAWN (owner, 2026-10-15): what the federation runs and the towns merely host — neutral ground
// with each estate's projection on it, the naming root and the universal resolver, the shared KMS operator and the
// doors — and then each town beside it with the estates it holds. The picture is built from the register and lit by
// probes; it adds nothing a reader could not get from /api/federation, /api/towns, /api/kms and /api/doors as text.
//
// Why these buildings are HERE and not on a town's portal: spec 440 roots the universal namespace on one chain (§C) and
// makes the KMS one operator for every town (§A). A town that hosts them lists them as `kind: federation` and draws
// them no more than it draws another town's registry. Lit windows are probes that answered; presence is the register;
// nothing drawn is a permission (spec 439 D2).
import type { Federation, FederationTown } from './federation';
import { shade, street, town, type PlaceInput, type TownSceneV1 } from './scene';

/** Each town its own colour, in the order the federation lists them. */
const TOWN_TONES = ['#7f9bd1', '#5fb39a', '#d98c5f', '#b48fd6', '#d6b24a', '#6fb3c9'];

export interface GroundSignals {
  towns: Record<string, boolean | null>;
  /** The estates each town LISTS (its own /api/town), by town id. An estate lives in the town whose manifest holds it — the
   *  register's `chainId` on an estate is the chain its PROJECTION anchors on, which stays put when the estate moves. */
  townEstates: Record<string, string[]>;
  /** Each listed estate's Home, as its town said it (for estates the register does not hold). */
  townEstateHomes?: Record<string, Record<string, string>>;
  naming: boolean | null;
  kms: boolean | null;
  doors: Record<string, boolean | null>;
}

const host = (u: string | undefined | null): string => { try { return u ? new URL(u).host : ''; } catch { return ''; } };
const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;

/** The town whose naming service answers for the root chain — the one the universal namespace is rooted on. */
export function rootTown(fed: Federation): FederationTown | undefined {
  return fed.towns.find((t) => t.chainId === fed.naming.rootChain);
}

export function groundScene(fed: Federation, s: GroundSignals, origin: string): TownSceneV1 {
  const parts: ReturnType<typeof street>[] = [];
  let ox = 0;
  const live = fed.towns.filter((t) => t.status !== 'retired');

  // Neutral ground: the registry no estate controls, and each estate's projection on it.
  const neutral: PlaceInput[] = [
    { id: 'neutral-ground', kind: 'registry', label: 'neutral ground', sub: `eip155:${fed.registry.chainId} · ${short(fed.registry.address)}`, href: '#ground', lit: true, pinned: true,
      desc: 'Neutral ground: a registry no estate controls. Each estate posts a commitment to the grants it vouches for, so another town can check them.' },
    ...fed.estates.map((e): PlaceInput => ({ id: `projection:${e.id}`, kind: 'org', label: `${e.id} · projection`, sub: e.declaredOnChain ? 'signer declared on chain' : e.governance ? 'signer not declared on chain' : 'no estate agent', href: '#ground', lit: !!e.governance && !!e.declaredOnChain,
      desc: `${e.id}'s commitment on neutral ground: what its agents may do, provable to any town. ${e.declaredOnChain ? 'Its signer is declared on chain.' : 'Its signer is not declared on chain yet.'}` })),
  ];
  const g = street(neutral, { cols: Math.max(2, neutral.length), tone: '#9aa7e8', label: 'neutral ground', href: '#ground', ox, oy: 0, desc: 'Neutral ground: where estates in every town post commitments others can verify.' });
  parts.push(g); ox += g.w + 2;

  // The federation's services: the naming root, the resolver, the shared operator, the doors.
  const root = rootTown(fed);
  const services: PlaceInput[] = [
    { id: 'naming-root', kind: 'registry', label: 'naming root', sub: root?.naming ? host(root.naming) : `eip155:${fed.naming.rootChain}`, href: root?.naming ?? '#names', lit: s.naming === true, pinned: true,
      desc: `The naming root: one namespace (${fed.naming.roots.map((r) => '.' + r).slice(0, 4).join(' ')} …) for every town, kept on chain eip155:${fed.naming.rootChain}.` },
    { id: 'resolver', kind: 'service', label: 'universal resolver', sub: host(origin), href: '#names', lit: true, pinned: true,
      desc: 'The universal resolver: looks a name up in every town at once and says which town and chain it belongs to.' },
    { id: 'kms', kind: 'treasury', label: 'kms · shared operator', sub: fed.kms.host, href: '#kms', lit: s.kms === true, pinned: true,
      desc: 'Shared key custody: one tenant per estate in a confidential VM. Keys sign there and never leave it.' },
    ...fed.doors.map((d): PlaceInput => ({ id: `door:${d.estate}`, kind: 'service', label: `door · ${d.estate}`, sub: host(d.url), href: '#doors', lit: s.doors[d.estate] === true,
      desc: `The door into ${d.estate}: a visiting agent from another town proves what it holds here. It admits on evidence and grants nothing.` })),
  ];
  const f = street(services, { cols: Math.max(3, Math.ceil(services.length / 2)), tone: '#d6b24a', label: 'the federation', href: '#names', ox, oy: 0, desc: 'The federation: services every town shares (names, the resolver, key custody, the doors), run by no town.' });
  parts.push(f); ox += f.w + 2;

  // THE TOWNS, on their own row below the federation, each a district of its own colour: its town hall (a spire,
  // named) and the estates RUNNING in it. A town's own list decides (a stopped estate is left out; one not yet on
  // neutral ground is still its estate); with no list, the register's estates on its chain.
  const fedDepth = Math.max(...parts.map((p) => p.d));
  let tx = 0;
  live.forEach((t, i) => {
    const tone = TOWN_TONES[i % TOWN_TONES.length]!;
    // The projection chain can differ from the home chain. A directory listing alone
    // cannot associate a town with an estate that has the same local name.
    const registered = new Map(fed.estates.filter((e) => !('source' in t && t.source === 'directory')
      && (e.homeChainId ?? e.chainId) === t.chainId).map((e) => [e.id, e]));
    const estates = [...new Set(s.townEstates[t.id] ?? registered.keys())];
    const name = (t as FederationTown & { name?: string }).name ?? t.id;
    const places: PlaceInput[] = [
      { id: `town:${t.id}`, kind: 'church', label: name, sub: `town hall · eip155:${t.chainId} · ${t.status}`, href: t.portal ?? t.agent ?? '#towns', lit: s.towns[t.id] === true, pinned: true, tone, scale: 1.25,
        desc: `${name}: a town, its own chain (eip155:${t.chainId}) and ${estates.length} running estate${estates.length === 1 ? '' : 's'}. ${s.towns[t.id] === true ? 'Its town agent answered just now.' : 'Its town agent did not answer.'} Click for its page.` },
      ...estates.map((id): PlaceInput => {
        const e = registered.get(id);
        const home = e?.home ?? s.townEstateHomes?.[t.id]?.[id];
        return {
          id: e ? `estate:${id}` : `estate:${t.id}:${id}`, kind: 'household', label: id,
          sub: host(home) || 'listed by ' + name, href: home ?? t.portal ?? '#towns',
          lit: !!e?.governance, tone: shade(tone, 0.25),
          desc: `${id}: an estate in ${name}. ${e?.governance ? 'Its grants are on neutral ground.' : 'No registered projection here.'} ${home ? 'Click for its Home.' : 'Click for the town.'}`,
        };
      }),
    ];
    // A square-ish block: two rows once there are more than three buildings.
    const cols = places.length > 3 ? Math.ceil(places.length / 2) : Math.max(2, places.length);
    const p = street(places, { cols, tone, label: name, href: t.portal ?? '#towns', ox: tx, oy: fedDepth + 6, desc: `${name}: a town on chain eip155:${t.chainId}, with ${estates.length} running estate${estates.length === 1 ? '' : 's'}.` });
    parts.push(p); tx += p.w + 3;
  });
  return town(parts, `The federation: neutral ground with ${fed.estates.length} projection(s), the naming root and resolver, the KMS operator, ${fed.doors.length} door(s), and ${live.length} town(s). Lit windows are services that answered their probe.`);
}
