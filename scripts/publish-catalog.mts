// Publish the federation's standard skills catalog (apps/catalog) — the operator's act, never a request's.
//
//   pnpm catalog:publish                 show what would be published; changes nothing
//   pnpm catalog:publish --run           write it: definitions by digest, then the signed index
//   --pins <agentic.lock.json>           refuse any definition that is not the one pinned there
//   --bucket <name>                      the R2 bucket (default ap-federation-catalog)
//
// Each standard archetype (catalog/standard.json) is read from the authoring registry, and is published only if its
// bytes hash to the digest it was served with. The index is signed by the catalog key: a secp256k1 key made on first
// use at ~/.config/ap-federation/catalog.key (mode 600; never printed). Its address is the `catalog.signer` that
// federation.yaml records and that consumers check.
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync, mkdtempSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { canonical, catalogDocument, checkServed, type StandardArchetype } from './lib/catalog.mjs';

const argv = process.argv.slice(2);
const flag = (n: string) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const RUN = argv.includes('--run');
const BUCKET = flag('--bucket') ?? 'ap-federation-catalog';
const std = JSON.parse(readFileSync(new URL('../catalog/standard.json', import.meta.url), 'utf8')) as { source: string; archetypes: StandardArchetype[] };
const pins = flag('--pins') ? (JSON.parse(readFileSync(flag('--pins')!, 'utf8')).definitions ?? {}) as Record<string, { digest: string }> : {};

function catalogKey(): `0x${string}` {
  const dir = join(homedir(), '.config', 'ap-federation');
  const file = join(dir, 'catalog.key');
  if (!existsSync(file)) {
    if (!RUN) return generatePrivateKey(); // a dry run signs with a throwaway key and says so
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, generatePrivateKey() + '\n', { mode: 0o600 });
    chmodSync(file, 0o600);
  }
  return readFileSync(file, 'utf8').trim() as `0x${string}`;
}

const work = mkdtempSync(join(tmpdir(), 'ap-catalog-'));
const put = (key: string, body: unknown) => {
  const f = join(work, key.replace(/\//g, '_'));
  writeFileSync(f, JSON.stringify(body));
  const r = spawnSync('pnpm', ['exec', 'wrangler', 'r2', 'object', 'put', `${BUCKET}/${key}`, '--file', f, '--content-type', 'application/json', '--remote'], { cwd: new URL('../apps/catalog/', import.meta.url).pathname, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`could not write ${key}: ${(r.stderr || r.stdout).trim().split('\n').pop()}`);
};

const entries = [];
for (const a of std.archetypes) {
  const url = `${std.source}/context/contexts/${a.context}/archetypes/${a.archetype}/definition?version=${a.version}`;
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${a.context}/${a.archetype}: ${url} answered ${r.status}`);
  const body = await r.json() as { definition?: any; digest?: string };
  const entry = checkServed(a, body, pins[`${a.context}/${a.archetype}`]?.digest);
  entries.push(entry);
  console.log(`  ✓ ${a.context}/${a.archetype}@${a.version}  ${entry.digest}${pins[`${a.context}/${a.archetype}`] ? '  (pinned)' : ''}`);
  if (RUN) put(`definitions/${entry.digest}.json`, { definition: body.definition, digest: entry.digest });
}

const account = privateKeyToAccount(catalogKey());
const catalog = catalogDocument(entries);
const signature = await account.signMessage({ message: canonical(catalog) });
const index = { catalog, signature, signer: account.address.toLowerCase() };
if (RUN) {
  put('index.json', index);
  console.log(`\n✓ Published ${entries.length} standard archetypes to ${BUCKET}, the index signed by ${index.signer}.`);
} else {
  console.log(`\nNothing was written (add --run). ${existsSync(join(homedir(), '.config', 'ap-federation', 'catalog.key')) ? `The index would be signed by ${index.signer}.` : 'No catalog key yet: --run makes one.'}`);
}
