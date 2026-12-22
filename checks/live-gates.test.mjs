// Offline only. The checked-in scripts are never invoked by these tests.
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

test('synthetic child processes distinguish passed, operator-only skip, failure and timeout', async t => {
  const root = mkdtempSync(join(tmpdir(), 'gate-check-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const script = join(root, 'gate.mts');
  const marker = "console.log('⊘ skipped: demo is operator-only — missing synthetic input');";
  for (const [body, expected] of [
    ["const ok: boolean = true; console.log(ok);", 'passed'],
    [marker, 'skipped'],
    [marker + ' process.exitCode = 2;', 'failed'],
    ['setInterval(() => {}, 1000);', 'timed out'],
  ]) {
    writeFileSync(script, body);
    assert.equal(await runGate({ id: 'demo', timeoutSec: expected === 'timed out' ? 0.25 : 6, script }, {}), expected);
  }
});
