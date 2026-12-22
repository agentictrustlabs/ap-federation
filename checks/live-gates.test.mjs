// Offline only. The checked-in scripts are never invoked by these tests.
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runGate, runLedger } from '../scripts/run-live-gates.mjs';

const ledger = JSON.parse(readFileSync('live-gates.json', 'utf8'));
const inputs = {
  HOME_URL: 'https://town.example/', FEDERATION_RPC_URL: 'synthetic-rpc', HOPECHAIN_RPC_URL: 'synthetic-other',
  NODE_OPTIONS: 'unexpected', UNUSED: 'discard', HCA_CLOUD_PROVIDER: 'discard',
};

test('all eleven scripts exist and receive only approved inputs, never included in the report', async () => {
  const calls = [];
  const report = await runLedger(ledger, inputs, async (gate, env) => {
    calls.push(gate.id);
    assert(existsSync(gate.script));
    assert.equal(env.HOME_URL, 'https://town.example');
    assert.equal(env.FEDERATION_RPC_URL, inputs.FEDERATION_RPC_URL);
    assert.equal(env.HOPECHAIN_RPC_URL, inputs.HOPECHAIN_RPC_URL);
    assert.equal(env.NODE_OPTIONS, gate.env?.NODE_OPTIONS);
    assert(!('UNUSED' in env || 'HCA_CLOUD_PROVIDER' in env));
    return gate.id === 'vault-record' ? 'skipped' : 'passed';
  });
  assert.equal(calls.length, 11);
  assert.deepEqual(calls, ledger.gates.map(gate => gate.id));
  assert(report.ok);
  assert.deepEqual(report.result.results.find(g => g.id === 'vault-record'),
    { id: 'vault-record', status: 'skipped', ok: false });
  assert.doesNotMatch(JSON.stringify(report), /synthetic|town\.example|discard/);
});

test('failures and timeouts fail the run, keeping all gate results', async () => {
  const report = await runLedger(ledger, {}, async ({ id }, env) => {
    assert.equal(env.HOME_URL, ledger.home);
    return id === 'f2-door' ? 'failed' : id === 'f3-twin' ? 'timed out' : 'passed';
  });
  assert.equal(report.ok, false);
  assert.deepEqual(report.failed, ['f2-door', 'f3-twin']);
  assert.equal(report.result.results.length, ledger.gates.length);
});

test('coverage changes, script substitutions or unapproved settings abort before any work', async () => {
  let calls = 0;
  for (const edit of [
    gates => gates.pop(),
    gates => { gates.at(-1).script = 'scripts/other.mts'; },
    gates => { gates.at(-1).required = false; },
    gates => { gates.at(-1).timeoutSec = 0; },
    gates => { gates.at(-1).env.NODE_OPTIONS = '--unexpected'; },
    gates => { gates.at(-1).env.PATH = 'unexpected'; },
  ]) {
    const changed = structuredClone(ledger);
    edit(changed.gates);
    await assert.rejects(runLedger(changed, inputs, () => { calls++; }));
  }
  await assert.rejects(runLedger(ledger, { HOME_URL: 'file:///unapproved' }, () => { calls++; }));
  assert.equal(calls, 0);
});

test('all seven operator-only scripts identify the correct ledger row when they skip', async t => {
  const root = mkdtempSync(join(tmpdir(), 'gate-operator-check-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const script = join(root, 'gate.mts');
  const helper = new URL('../scripts/lib/skip-if-absent.mts', import.meta.url).href;
  const skipped = [];
  for (const { id, script: sourceFile } of ledger.gates) {
    const source = readFileSync(sourceFile, 'utf8');
    if (!source.includes('skipIfOperatorFilesAbsent(')) continue;
    const declared = source.match(/skipIfOperatorFilesAbsent\('([^']+)'/u)?.[1];
    assert.equal(declared, id);
    // Exercise the actual helper with a known absent file, without executing a live gate.
    writeFileSync(script, `import { skipIfOperatorFilesAbsent } from ${JSON.stringify(helper)};
      skipIfOperatorFilesAbsent(${JSON.stringify(declared)}, [${JSON.stringify(join(root, 'missing'))}]);`);
    assert.equal(await runGate({ id, timeoutSec: 6, script }, {}), 'skipped');
    skipped.push(id);
  }
  assert.deepEqual(skipped.sort(), [
    'f2-door', 'f3-twin', 'member-payment', 'pap-twin', 'pay-outward', 'predicate-visitor', 'vault-record',
  ]);
});

const partialMarker = 'SKIPPED-operator-only (not run, not passed): ';
const partial = `console.log('${partialMarker}private-child-info');`;
const skip = "console.log('⊘ skipped: vault-record is operator-only — private-child-info');";

test('partial and whole skips respect gate ids, errors and timeouts', async t => {
  const root = mkdtempSync(join(tmpdir(), 'gate-check-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const script = join(root, 'gate.mts');
  assert(readFileSync('scripts/gate-f1-projection.mts', 'utf8').includes(partialMarker));
  for (const [id, body, expected] of [
    ['f1-projection', 'const ok: boolean = true; console.log(ok);', 'passed'],
    ['f1-projection', partial, 'partial'],
    ['f1-projection', partial + ' process.exitCode = 2;', 'failed'],
    ['vault-record', skip, 'skipped'],
    ['vault-record', skip + ' process.exitCode = 2;', 'failed'],
    ['vault-record', partial, 'failed'],
    ['pap-twin', skip, 'failed'],
    ['door-signature', skip.replace('vault-record', 'door-signature'), 'failed'],
    ['f1-projection', partial + ' setInterval(() => {}, 1000);', 'timed out'],
  ]) {
    writeFileSync(script, body);
    assert.equal(await runGate({ id, timeoutSec: expected === 'timed out' ? 0.5 : 6, script }, {}), expected);
  }
});

test('an F1 partial is never a pass, and the nightly summary exposes only ids and outcomes', async t => {
  const root = mkdtempSync(join(tmpdir(), 'gate-summary-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const script = join(root, 'gate.mts');
  const report = await runLedger(ledger, inputs, async gate => {
    if (!['f1-projection', 'vault-record'].includes(gate.id)) return 'passed';
    writeFileSync(script, "console.error('private-stderr');" + (gate.id === 'f1-projection' ? partial : skip));
    return runGate({ ...gate, script }, {});
  });
  assert.equal(report.ok, true);
  assert.deepEqual(report.failed, []);
  assert.deepEqual(report.result.results.find(g => g.id === 'f1-projection'),
    { id: 'f1-projection', status: 'partial', ok: false });
  assert.doesNotMatch(JSON.stringify(report), /private-|tail/);
  const summaryFile = join(root, 'summary.md');
  const failure = await runLedger(ledger, inputs, async ({ id }) =>
    id === 'f2-door' ? 'failed' : report.result.results.find(g => g.id === id).status);
  assert.equal(failure.ok, false);
  assert.deepEqual(failure.failed, ['f2-door']);
  // Even if an old report included the child tail, never echo or summarize it.
  failure.result.results[0].tail = [partialMarker + 'private-child-info'];
  const summary = spawnSync(process.execPath, ['scripts/run-live-gates.mjs', '--summary'], {
    input: JSON.stringify(failure), encoding: 'utf8', env: { GITHUB_STEP_SUMMARY: summaryFile },
  });
  assert.equal(summary.status, 0);
  assert.equal(summary.stderr, '');
  assert.equal(readFileSync(summaryFile, 'utf8'), summary.stdout);
  assert.doesNotMatch(summary.stdout, /private-|^Passed .*?(f1-projection|vault-record|f2-door)/m);
  assert.match(summary.stdout, /^Failed — f2-door$/m);
  assert.match(summary.stdout, /^Skipped for missing operator inputs — vault-record$/m);
  assert.match(summary.stdout, /^Partial coverage, public checks only — f1-projection$/m);
});
