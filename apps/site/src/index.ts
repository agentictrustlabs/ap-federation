// The federation's site (spec 440 §B) — federation.agenticprimitives.foundation.
//
// PUBLIC, READ-ONLY, KEYLESS. It answers from the register (federation.yaml, bundled as text) and from the towns'
// own public surfaces, fetched live: the town agent's API, the naming read API, the KMS operator's health. It holds
// no copy of any town's manifest and no record of anyone. It lists; it never grants (ADR-0056: resolution is never
// authority). One mechanism per read (ADR-0013): a surface that cannot be reached is reported as unreachable with
// its reason, never replaced by a cached or inferred answer.
//
//   GET /                      the page (Towns · KMS · Names · Neutral ground)
//   GET /api/federation        the register, as published
//   GET /api/towns             every town with live probes
//   GET /api/kms               the operator record, tenants, the four conditions, a live probe
//   GET /api/names?q=          the universal resolver (wave 1: over every live town's naming read API)
//   GET /api/names/<name>      one name across every live town
import federationYaml from '../../../federation.yaml';
import LICENSES from '../assets/dependency-licenses.txt';
import CONTAINER_LICENSE from '../assets/cloudflare/dependency-licenses.txt';
// The CVM's attestation, bundled as text (apps/site/wrangler.toml [[rules]]). Evidence, never a secret.
import ATTESTATION_JWT from '../assets/attestation.jwt';
import { parseFederation, validateFederation, type Federation, type FederationTown } from './federation';
import { looksLikeName, mergeTownRows, toNameRow, type NameRow, type TownNameResult, type TownSearchRow } from './resolver';
import { page } from './html';
import { groundScene, rootTown } from './ground';
import { sceneSvg } from './scene';
import { canonical, recoverSigner } from '../../directory/src/signed';

interface Env {
  PUBLIC_ORIGIN?: string;
  /** Service bindings to the federation's own Workers (apps/directory, apps/catalog); absent, their URLs are fetched. */
  DIRECTORY?: { fetch: typeof fetch };
  CATALOG?: { fetch: typeof fetch };
}

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, OPTIONS' };
const json = (body: unknown, status = 200, maxAge = 15): Response =>
  new Response(JSON.stringify(body, null, 2), { status, headers: { ...CORS, 'content-type': 'application/json; charset=utf-8', 'cache-control': `public, max-age=${maxAge}` } });

/** THE PAGE'S CSP (audit P10-federation-7): no script runs but the page's own inline one, admitted by its hash; the page fetches
 *  only this origin; nothing frames it. Computed per response because the script embeds the register. */
async function htmlCsp(html: string): Promise<string> {
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]!);
  const hashes = await Promise.all(scripts.map(async (s) => `'sha256-${btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))))}'`));
  return `default-src 'none'; script-src ${hashes.join(' ') || "'none'"}; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
}
/** An SVG opened on its own runs no script. */
const SVG_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'";

let cached: { fed: Federation; errors: string[] } | null = null;
function register(): { fed: Federation; errors: string[] } {
  if (!cached) {
    const fed = parseFederation(federationYaml);
    cached = { fed, errors: validateFederation(fed) };
  }
  return cached;
}

export interface Probe { url: string; ok: boolean; status: number | null; ms: number; body?: unknown; error?: string }

/** One GET, one timeout, the answer or the reason. Never a second mechanism. */
export async function probe(url: string, timeoutMs = 8000): Promise<Probe> {
  const t0 = Date.now();
  try {
    const r = await fetch(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(timeoutMs) });
    const text = await r.text();
    let body: unknown = text;
    try { body = JSON.parse(text); } catch { /* not JSON: keep the text */ }
    return { url, ok: r.ok, status: r.status, ms: Date.now() - t0, body: typeof body === 'string' ? body.slice(0, 2000) : body };
  } catch (e) {
    return { url, ok: false, status: null, ms: Date.now() - t0, error: e instanceof Error ? e.message : String(e) };
  }
}

const obj = (v: unknown): Record<string, unknown> | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null);

/** A federation service of our own: through its binding when the site has one, else over the internet. */
async function own(env: Env, which: 'DIRECTORY' | 'CATALOG', base: string | undefined, path: string): Promise<Probe> {
  const binding = env[which];
  if (!binding) return base ? probe(base + path) : { url: path, ok: false, status: null, ms: 0, error: 'not in the register' };
  const t0 = Date.now();
  try {
    const r = await binding.fetch(new Request('https://internal' + path, { headers: { accept: 'application/json' } }));
    const text = await r.text();
    let body: unknown = text; try { body = JSON.parse(text); } catch { /* text */ }
    return { url: (base ?? '') + path, ok: r.ok, status: r.status, ms: Date.now() - t0, body };
  } catch (e) { return { url: (base ?? '') + path, ok: false, status: null, ms: Date.now() - t0, error: e instanceof Error ? e.message : String(e) }; }
}

/** The directory's towns, as the register's are shaped: what each town's own signed descriptor said when it listed. */
async function directoryTowns(env: Env, fed: Federation): Promise<{ towns: Array<FederationTown & { source: 'directory'; name?: string; signer?: string; descriptor?: string; listedAt?: string }>; error?: string }> {
  const r = await own(env, 'DIRECTORY', fed.directory?.url, '/api/towns');
  if (!r.ok) return { towns: [], error: r.error ?? `HTTP ${r.status}` };
  const rows = (obj(r.body)?.towns as Record<string, any>[] | undefined) ?? [];
  return {
    // A town in the register (AP Commons, the federation's own) is shown once, as the register's, even when it also listed itself.
    towns: rows.filter((t) => t.source === 'directory' && !fed.towns.some((r) => r.id === t.id)).map((t) => ({
      id: String(t.id), chainId: Number(t.chainId), status: 'demo' as const, source: 'directory' as const, name: t.name, signer: t.signer, descriptor: t.descriptor, listedAt: t.listedAt,
      agent: t.services?.agent, portal: t.services?.agent, naming: t.services?.naming,
    })),
  };
}

function publicHome(value: unknown): string | undefined {
  if (typeof value !== 'string' || !URL.canParse(value)) return;
  const url = new URL(value);
  if (url.protocol === 'https:' && !url.username && !url.password) return value;
}

async function townView(t: FederationTown) {
  if (t.status === 'retired') return { ...t, probed: false, reason: 'retired: not probed' };
  const [health, town, naming, services] = await Promise.all([
    t.agent ? probe(`${t.agent}/api/health`) : null,
    t.agent ? probe(`${t.agent}/api/town`) : null,
    t.naming ? probe(`${t.naming}/api/town`) : null,
    // The town agent probes every service live before answering; give it longer than the rest.
    t.agent ? probe(`${t.agent}/api/services`, 25_000) : null,
  ]);
  const townBody = town?.ok ? obj(town.body) : null;
  const namingBody = obj(naming?.body);
  const svc = Array.isArray(services?.body) ? (services!.body as Record<string, unknown>[]) : [];
  return {
    ...t,
    probed: true,
    agentHealth: health ? { ok: health.ok, status: health.status, ms: health.ms, error: health.error } : null,
    declaredStatus: townBody?.status ?? null,
    chain: townBody?.chain ?? null,
    estates: Array.isArray(townBody?.estates) ? townBody.estates.flatMap((entry) => {
      const estate = obj(entry);
      return estate && typeof estate.id === 'string' && estate.id
        ? [{ ...estate, home: publicHome(estate.home) }] : [];
    }) : [],
    services: svc.map((s) => ({ id: s.id, kind: s.kind, hosts: s.hosts, agentName: s.agentName, estates: s.estates, signals: s.signals, description: s.description })),
    servicesError: services && !services.ok ? (services.error ?? `HTTP ${services.status}`) : undefined,
    names: namingBody
      ? { ok: naming!.ok, block: namingBody.block ?? null, roots: Array.isArray(namingBody.roots) ? (namingBody.roots as Record<string, unknown>[]).map((r) => ({ tld: r.tld, kind: r.kind, count: r.count, priced: r.priced, estates: r.estates })) : [], fees: namingBody.fees ?? null }
      : { ok: false, error: naming?.error ?? (naming ? `HTTP ${naming.status}` : 'no naming service declared') },
  };
}

async function namesSearch(fed: Federation, q: string): Promise<{ q: string; kind: 'label' | 'name'; rootChain: number; towns: TownNameResult[]; rows: NameRow[]; rule: string }> {
  const live = fed.towns.filter((t) => t.naming && t.status !== 'retired');
  const kind = looksLikeName(q) ? 'name' : 'label';
  const towns = await Promise.all(live.map(async (t): Promise<TownNameResult> => {
    const r = await probe(`${t.naming}/api/search?q=${encodeURIComponent(q)}`);
    const body = obj(r.body);
    let rows = Array.isArray(body?.rows) ? (body!.rows as TownSearchRow[]) : [];
    // A FULL NAME is answered by the town as "this is a name" (`kind: 'name'`, no rows): follow it to the name itself,
    // so `maya-fernandes.me` resolves to one row rather than to an empty table (2026-10-15).
    if (r.ok && body?.kind === 'name' && typeof body.name === 'string' && rows.length === 0) {
      const one = obj((await probe(`${t.naming}/api/name/${encodeURIComponent(body.name)}`)).body);
      if (one && typeof one.name === 'string' && one.status !== 'invalid') rows = [{ name: one.name, kind: (one.kind as string) ?? null, status: (one.status as string) ?? 'unknown', agent: (one.agent as string) ?? null }];
    }
    return {
      town: t.id,
      chainId: t.chainId,
      ok: r.ok,
      block: typeof body?.block === 'number' ? (body.block as number) : null,
      error: r.ok ? undefined : (r.error ?? `HTTP ${r.status}`),
      rows: rows.map((row) => toNameRow(row, t, fed.naming.rootChain)),
    };
  }));
  return { q, kind, rootChain: fed.naming.rootChain, towns, rows: mergeTownRows(towns), rule: 'a name outside its home town is never shown bare; the site is in no town, so every row carries its town and chain (naming doc N4)' };
}

async function nameAcross(fed: Federation, name: string) {
  const live = fed.towns.filter((t) => t.naming && t.status !== 'retired');
  const towns = await Promise.all(live.map(async (t) => {
    const r = await probe(`${t.naming}/api/name/${encodeURIComponent(name)}`);
    const b = obj(r.body);
    const row = b ? toNameRow({ name: String(b.name ?? name), kind: (b.kind as string) ?? null, status: (b.status as string) ?? 'unknown', agent: (b.agent as string) ?? null }, t, fed.naming.rootChain) : null;
    return {
      town: t.id, chainId: t.chainId, ok: r.ok, block: b?.block ?? null, error: r.ok ? undefined : (r.error ?? `HTTP ${r.status}`),
      row,
      // `identity` (the town naming service, 2026-10-15): the agent's canonical id (its HOME account, atl:nativeId), the
      // account the name points at on THAT chain and its role (home | satellite | undeclared), every account by chain, the
      // estate and Home. Passed through as the town says it; the site adds nothing and promotes nothing.
      detail: b ? { displayName: b.displayName ?? null, owner: b.owner ?? null, presented: b.presented ?? null, presentsThis: b.presentsThis ?? null, declared: b.declared ?? null, signals: b.signals ?? null, records: b.records ?? null, issuedBy: b.estate ?? b.by ?? null, identity: b.identity ?? null } : null,
    };
  }));
  return { name, rootChain: fed.naming.rootChain, towns, home: towns.find((t) => t.row?.status === 'registered')?.town ?? null };
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    // THE FEDERATION'S OWN SERVICES, under this one address: /directory/* and /catalog/* go to their Workers over service
    // bindings, path and method as sent, their answers (and CORS) as they give them. The site adds nothing and keeps
    // nothing: the directory decides what it accepts, and the catalog accepts no writes at all.
    const svc = url.pathname.match(/^\/(directory|catalog)(\/.*)?$/);
    if (svc) {
      const binding = svc[1] === 'directory' ? env.DIRECTORY : env.CATALOG;
      if (!binding) return json({ error: `${svc[1]} is not bound on this deployment` }, 503);
      const inner = new URL((svc[2] || '/') + url.search, 'https://internal');
      return binding.fetch(new Request(inner, req));
    }
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    if (req.method !== 'GET') return json({ error: 'method_not_allowed' }, 405);
    const { fed, errors } = register();
    const p = url.pathname.replace(/\/+$/, '') || '/';

    if (p === '/dependency-licenses.txt') {
      return new Response(LICENSES + '\n' + CONTAINER_LICENSE, { headers: { 'Content-Type': 'text/plain; charset=utf-8', 'X-Content-Type-Options': 'nosniff' } });
    }

    // THE ATTESTATION, served at the operator host. A dated statement, and it says so: MAA signs it for eight
    // hours while what it attests — the launch measurement — changes only when the VM image does. An expired
    // token is still served, with `fresh: false`, because hiding it would leave a verifier with nothing to
    // check; silence is not a safer answer than a stale one that admits it.
    if (p === '/.well-known/attestation') {
      const token = String(ATTESTATION_JWT).trim();
      const claims = (() => { try { return JSON.parse(atob((token.split('.')[1] ?? '').replace(/-/g, '+').replace(/_/g, '/'))) as Record<string, unknown>; } catch { return {}; } })();
      const exp = Number(claims.exp ?? 0) * 1000;
      if (url.searchParams.get('format') === 'json' || req.headers.get('accept')?.includes('application/json')) {
        return json({
          token,
          fresh: Date.now() < exp,
          issuedAt: claims.iat ? new Date(Number(claims.iat) * 1000).toISOString() : null,
          expiresAt: exp ? new Date(exp).toISOString() : null,
          attestationType: claims['x-ms-attestation-type'] ?? null,
          complianceStatus: claims['x-ms-compliance-status'] ?? null,
          isDebuggable: claims['x-ms-sevsnpvm-is-debuggable'] ?? null,
          launchMeasurement: claims['x-ms-sevsnpvm-launchmeasurement'] ?? null,
          issuer: claims.iss ?? null,
          verify: 'the signing keys are at the issuer\'s /certs (jku in the JWT header); the launch measurement is what survives the token\'s expiry',
          mintedBy: 'ap-federation scripts/mint-cvm-attestation.mts — the CVM has no outbound network and needs none',
        }, 200, 60);
      }
      return new Response(token + '\n', { status: 200, headers: { 'content-type': 'application/jwt', 'cache-control': 'public, max-age=60', 'access-control-allow-origin': '*' } });
    }

    if (p === '/api/federation') return json({ ...fed, registerErrors: errors, generatedBy: 'ap-federation apps/site', readOnly: true }, 200, 60);
    // ONE URL THAT BOOTSTRAPS EVERYTHING: where the directory, the names, the naming root and the catalog are.
    if (p === '/.well-known/ap-federation.json') {
      const n = fed.naming;
      return json({
        type: 'ap.federation.v1',
        site: url.origin,
        directory: { url: url.origin + '/directory', towns: url.origin + '/directory/api/towns', names: url.origin + '/directory/api/names/{name}', homes: url.origin + '/directory/api/homes' },
        naming: {
          rootChain: n.rootChain, chainId: n.rootChain, registry: n.rootRegistry, universalResolver: n.universalResolver,
          ...(n.attributeResolver ? { resolver: n.attributeResolver } : {}), ...(n.gateway ? { gateway: n.gateway } : {}),
          ...(n.registrars ? { roots: n.registrars } : {}), resolverApi: n.resolver,
          records: ['atl:displayName', 'atl:accounts', 'atl:homepage', 'atl:a2aEndpoint', 'atl:mcpEndpoint', 'atl:cardUri', 'atl:cardDigest', 'atl:metadataURI', 'atl:metadataHash'],
        },
        ...(fed.catalog ? { catalog: { url: fed.catalog.url, signer: fed.catalog.signer, index: fed.catalog.url + '/index.json' } } : {}),
        note: 'Nothing here grants anything. Names are claimed by anyone at the root\'s open registrars and owned by whoever claims them; a name\'s records are written by its owner only.',
      }, 200);
    }
    if (p === '/api/towns') {
      const listed = await directoryTowns(env, fed);
      const [register, directory] = await Promise.all([Promise.all(fed.towns.map(townView)), Promise.all(listed.towns.map(async (t) => ({ ...(await townView(t)), source: 'directory', name: t.name, signer: t.signer, descriptor: t.descriptor, listedAt: t.listedAt })))]);
      return json({ towns: [...register.map((t) => ({ ...t, source: 'register' })), ...directory.filter((d: { id?: string }) => !register.some((t) => t.id === d.id))], directory: { url: fed.directory?.url ?? null, error: listed.error ?? null }, at: new Date().toISOString() }, 200, 15);
    }
    // THE STANDARD SKILLS CATALOG: its index, and whether the register's catalog key signed it. Checked here, keyless.
    // STUDIO — the overall view: the federation's own services, live, and every town with its rule and its estates,
    // each linking into the app that manages it (the town's own app, the estate's own Home). Read-only: management is
    // done with the owner's own key, in AP Studio or in that town's or estate's app — never here.
    if (p === '/api/studio') {
      const ESTATES = 'https://estates.agenticprimitives.foundation';
      const [ov, cat, est, res] = await Promise.all([
        own(env, 'DIRECTORY', fed.directory?.url, '/api/overview'),
        own(env, 'CATALOG', fed.catalog?.url, '/index.json'),
        probe(ESTATES + '/api/towns'),
        fed.naming.gateway ? fetch(fed.naming.gateway, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_blockNumber', params: [] }), signal: AbortSignal.timeout(8000) }).then((r) => r.json() as Promise<{ result?: string }>).catch(() => null) : Promise.resolve(null),
      ]);
      const idx = obj(cat.body);
      const signedBy = idx?.catalog ? recoverSigner(canonical(idx.catalog), idx.signature) : null;
      const block = typeof res?.result === 'string' ? Number.parseInt(res.result, 16) : null;
      const services = [
        { id: 'directory', name: 'Town directory and names', url: (env.PUBLIC_ORIGIN ?? url.origin) + '/directory', ok: ov.ok, detail: ov.ok ? `${(obj(ov.body)?.towns as unknown[] | undefined)?.length ?? 0} towns` : (ov.error ?? `HTTP ${ov.status}`) },
        { id: 'catalog', name: 'Standard capabilities catalog', url: fed.catalog?.url ?? null, ok: cat.ok && !!signedBy && signedBy.toLowerCase() === fed.catalog?.signer?.toLowerCase(), detail: cat.ok ? `${((obj(idx?.catalog)?.entries as unknown[]) ?? []).length} archetypes, signed by ${signedBy ?? 'nobody'}` : (cat.error ?? `HTTP ${cat.status}`) },
        { id: 'estates', name: 'Estate service', url: ESTATES, ok: est.ok, detail: est.ok ? `builds estates for ${((obj(est.body)?.towns as unknown[]) ?? []).length} town(s)` : (est.error ?? `HTTP ${est.status}`) },
        { id: 'naming-root', name: 'Naming root', url: fed.naming.gateway ?? null, ok: block !== null, detail: `chain eip155:${fed.naming.rootChain}` + (block !== null ? ` · block ${block}` : fed.naming.gateway ? ' · did not answer' : ' · no public gateway yet') + (fed.naming.registrars ? ' · open roots: ' + Object.keys(fed.naming.registrars).map((r) => '.' + r).join(' ') : '') },
        { id: 'resolver', name: 'Universal resolver', url: fed.naming.resolver, ok: true, detail: 'resolves a name across every town' },
      ];
      return json({ services, towns: (obj(ov.body)?.towns as unknown[]) ?? [], at: new Date().toISOString() }, 200, 30);
    }
    if (p === '/api/catalog') {
      const r = await own(env, 'CATALOG', fed.catalog?.url, '/index.json');
      const idx = obj(r.body);
      const signedBy = idx?.catalog ? recoverSigner(canonical(idx.catalog), idx.signature) : null;
      const expected = fed.catalog?.signer?.toLowerCase() ?? null;
      return json({
        url: fed.catalog?.url ?? null, signer: expected, ok: r.ok, error: r.ok ? null : (r.error ?? `HTTP ${r.status}`),
        verified: !!signedBy && !!expected && signedBy.toLowerCase() === expected,
        signedBy, issuedAt: obj(idx?.catalog)?.issuedAt ?? null, entries: (obj(idx?.catalog)?.entries as unknown[]) ?? [],
      }, 200, 30);
    }
    if (p === '/api/kms') {
      const k = fed.kms;
      const [health, attestation] = await Promise.all([probe(k.probe), k.attestation ? probe(k.attestation) : null]);
      return json({ ...k, probeResult: { ok: health.ok, status: health.status, ms: health.ms, body: health.body, error: health.error }, attestationResult: attestation ? { ok: attestation.ok, status: attestation.status } : { ok: false, error: 'not published yet (spec 440 A5 step 4)' }, holds: 'no key, token, seed or caller credential appears here; the operator\'s record on the CVM is authoritative' }, 200, 15);
    }
    if (p === '/api/names') {
      const q = (url.searchParams.get('q') ?? '').trim().toLowerCase();
      if (!q) return json({ error: 'q_required', hint: 'a label (alice) or a name (alice.me, vault.svc@richcanvas.org)' }, 400);
      if (q.length > 128) return json({ error: 'q_too_long' }, 400);
      return json(await namesSearch(fed, q), 200, 15);
    }
    if (p.startsWith('/api/names/')) {
      const name = decodeURIComponent(p.slice('/api/names/'.length)).trim().toLowerCase();
      if (!looksLikeName(name)) return json({ error: 'not_a_name', name }, 400);
      return json(await nameAcross(fed, name), 200, 15);
    }
    // THE PICTURE (owner, 2026-10-15): the federation's own ground, lit by the same probes the text views use.
    if (p === '/api/scene' || p === '/api/scene.svg') {
      // The register's towns and the directory's: one federation in the picture, as in the list.
      const listedTowns = (await directoryTowns(env, fed)).towns;
      const all: Federation = { ...fed, towns: [...fed.towns, ...listedTowns] };
      const live = all.towns.filter((t) => t.status !== 'retired');
      const townEstateHomes: Record<string, Record<string, string>> = Object.create(null);
      const root = rootTown(fed);
      const [towns, townEstates, naming, kms, doors] = await Promise.all([
        Promise.all(live.map(async (t) => [t.id, t.agent ? (await probe(`${t.agent}/api/health`)).ok : null] as const)),
        Promise.all(live.map(async (t) => {
          const r = t.agent ? await probe(`${t.agent}/api/town`) : null;
          const estates = r?.ok ? obj(r.body)?.estates : null;
          if (!Array.isArray(estates)) return [t.id, null] as const;
          const ids = new Set<string>();
          const homes: Record<string, string> = Object.create(null);
          for (const entry of estates) {
            const e = obj(entry);
            if (!e || e.status === 'stopped' || typeof e.id !== 'string' || !e.id || ids.has(e.id)) continue;
            ids.add(e.id);
            const home = publicHome(e.home);
            if (home) homes[e.id] = home;
          }
          townEstateHomes[t.id] = homes;
          return [t.id, [...ids]] as const;
        })),
        root?.naming ? probe(`${root.naming}/api/health`) : null,
        probe(fed.kms.probe),
        Promise.all(fed.doors.map(async (d) => [d.estate, (await probe(`${d.url}/health`)).ok] as const)),
      ]);
      // Preserve the original flat API only for unambiguous ids. The scene always looks up Homes by town.
      const estateHomes: Record<string, string> = Object.create(null);
      const seen = new Set<string>();
      for (const [town, ids] of townEstates) {
        for (const id of ids ?? []) {
          const home = townEstateHomes[town]?.[id];
          if (seen.has(id)) delete estateHomes[id];
          else if (home) estateHomes[id] = home;
          seen.add(id);
        }
      }
      const signals = {
        towns: Object.fromEntries(towns),
        townEstates: Object.fromEntries(townEstates.filter((x): x is readonly [string, string[]] => x[1] !== null)),
        townEstateHomes, estateHomes, naming: naming ? naming.ok : null, kms: kms.ok, doors: Object.fromEntries(doors),
      };
      const scene = groundScene(all, signals, env.PUBLIC_ORIGIN ?? url.origin);
      if (p === '/api/scene') return json({ scene, signals, at: new Date().toISOString() }, 200, 30);
      return new Response(sceneSvg(scene), { headers: { ...CORS, 'content-type': 'image/svg+xml; charset=utf-8', 'cache-control': 'public, max-age=30', 'content-security-policy': SVG_CSP } });
    }
    if (p === '/api/credentials') {
      // THE PREDICATE GRADE, read live from each door: what it asks, which issuers the register lists, whether its verifier
      // answers. The site reads no chain (keyless); the door does, and says what it read.
      const c = fed.credentials ?? null;
      const doors = await Promise.all(fed.doors.filter((d) => d.credentialProofs).map(async (d) => { const r = await probe(`${d.url}/federation/credentials`); return { estate: d.estate, url: d.url, policy: d.credentialProofs, live: r.ok ? r.body : null, error: r.ok ? null : (r.error ?? `HTTP ${r.status}`) }; }));
      return json({ credentials: c, doors, issuers: (c?.issuers ?? []).map((i) => ({ ...i, anchoringWire: undefined })), at: new Date().toISOString() }, 200, 30);
    }
    if (p === '/api/doors') {
      const doors = await Promise.all(fed.doors.map(async (d) => {
        const [health, receipts] = await Promise.all([probe(`${d.url}/health`), probe(`${d.url}/federation/receipts`)]);
        const rb = obj(receipts.body);
        // 443 W0: the door's public ledger face is counts · codes · subject digests (no ids, no accounts); the site shows that and holds no copy.
        return { ...d, health: { ok: health.ok, status: health.status, ms: health.ms, configured: obj(health.body)?.configured ?? null, boundaryId: obj(health.body)?.boundaryId ?? null }, ledger: rb && typeof rb.counts === 'object' ? { counts: rb.counts, byCode: rb.byCode ?? {}, recent: Array.isArray(rb.recent) ? (rb.recent as Record<string, unknown>[]).slice(0, 25) : [] } : null, receiptsError: receipts.ok ? undefined : (receipts.error ?? `HTTP ${receipts.status}`) };
      }));
      return json({ doors, at: new Date().toISOString() }, 200, 10);
    }
    if (p === '/api/health') return json({ ok: true, service: 'ap-federation-site', federation: fed.federation, towns: fed.towns.length, registerErrors: errors.length }, 200, 5);
    if (p.startsWith('/api/')) return json({ error: 'not_found' }, 404);
    const html = page(fed, errors, env.PUBLIC_ORIGIN ?? url.origin, (await directoryTowns(env, fed)).towns.length);
    // Keep the response identical to the page we hashed. In particular, Cloudflare's
    // automatic Web Analytics beacon cannot run under this page's script policy.
    return new Response(html, { headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'public, max-age=60, no-transform',
      'content-security-policy': await htmlCsp(html),
    } });
  },
};
