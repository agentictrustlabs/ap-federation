// Only the checked-in Federation ledger. Never run a shell or publish child output.
import './check-evaluation-install.mjs';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const required = [
  'f1-projection', 'federation-site', 'f2-door', 'f3-twin', 'door-signature',
  'projector-freshness', 'vault-record', 'pay-outward', 'predicate-visitor', 'pap-twin', 'member-payment',
];
// These seven scripts use skipIfOperatorFilesAbsent. F1 still runs public checks.
const operatorOnly = new Set([
  'f2-door', 'f3-twin', 'vault-record', 'pay-outward', 'predicate-visitor', 'pap-twin', 'member-payment',
]);
const settings = new Set([
  'FEDERATION_ESTATE', 'FEDERATION_SITE_URL', 'FEDERATION_DOOR_URL', 'FEDERATION_PROJECTOR_URL',
  'FEDERATION_VAULT_SECRET_DIR', 'FEDERATION_PAYER_HOME', 'A2A_ALLOW_LOCAL_DEVICE_KEY',
]);

function validate(gates) {
  // Validate the whole run before any gate can start. Changes to coverage require review.
  assert.deepEqual(gates.map(g => g.id).sort(), [...required].sort(), 'Unexpected Federation gate list');
  for (const gate of gates) {
    const slug = gate.id === 'pay-outward' ? 'f3-pay-outward' : gate.id;
    assert.equal(gate.script, 'scripts/gate-' + slug + '.mts');
    assert.equal(gate.required, true);
    assert(Number.isInteger(gate.timeoutSec) && gate.timeoutSec > 0 && gate.timeoutSec <= 900);
    for (const [key, value] of Object.entries(gate.env ?? {})) {
      assert(typeof value === 'string');
      if (key === 'NODE_OPTIONS') {
        assert(/^(?:--max-old-space-size=8192 )?--dns-result-order=ipv4first$/.test(value));
      } else assert(settings.has(key), 'Unapproved gate setting');
    }
  }
}

export function runGate(gate, env) {
  return new Promise(resolve => {
    const group = process.platform !== 'win32';
    const child = spawn(process.execPath, ['--import', 'tsx', gate.script], {
      cwd: root, env, detached: group, stdio: ['ignore', 'pipe', 'ignore'],
    });
    let coverage = 'passed', timedOut = false;
    const output = createInterface({ input: child.stdout });
    output.on('line', line => {
      if (coverage === 'failed') return;
      // A recognized marker changes coverage only. Discard the detail, including file paths.
      if (line.startsWith('⊘ skipped:')) {
        coverage = operatorOnly.has(gate.id) && line.startsWith(`⊘ skipped: ${gate.id} is operator-only — `)
          ? 'skipped' : 'failed';
      } else if (line.startsWith('SKIPPED-operator-only')) {
        coverage = gate.id === 'f1-projection' && line.startsWith('SKIPPED-operator-only (not run, not passed): ')
          ? 'partial' : 'failed';
      }
    });
    const stop = () => {
      if (!child.pid) return;
      try {
        if (group) process.kill(-child.pid, 'SIGKILL');
        else child.kill('SIGKILL');
      } catch (error) {
        if (error.code !== 'ESRCH') throw error;
      }
    };
    const timer = setTimeout(() => { timedOut = true; stop(); }, gate.timeoutSec * 1000);
    // A cancelled operator run must never start a later gate.
    const cancel = () => { stop(); process.exit(1); };
    process.once('SIGTERM', cancel);
    process.once('SIGINT', cancel);
    child.on('error', () => resolve('failed'));
    child.on('close', code => {
      clearTimeout(timer);
      process.off('SIGTERM', cancel);
      process.off('SIGINT', cancel);
      resolve(timedOut ? 'timed out' : code !== 0 ? 'failed' : coverage);
    });
  });
}

export async function runLedger(ledger, source, execute) {
  validate(ledger.gates);
  const home = new URL(source.HOME_URL || ledger.home);
  assert(home.protocol === 'https:' && !home.username && !home.password && !home.search && !home.hash);
  const env = { HOME_URL: home.href.replace(/\/$/, ''), npm_config_offline: 'true' };
  for (const key of ['PATH', 'HOME', 'TMPDIR', 'SystemRoot', 'FEDERATION_RPC_URL', 'HOPECHAIN_RPC_URL']) {
    if (source[key]) env[key] = source[key];
  }
  const results = [], failed = [];
  for (const gate of ledger.gates) {
    const status = await execute(gate, { ...env, ...gate.env });
    const permittedSkip = (status === 'skipped' && operatorOnly.has(gate.id))
      || (status === 'partial' && gate.id === 'f1-projection');
    if (status !== 'passed' && !permittedSkip) failed.push(gate.id);
    results.push({ id: gate.id, status, ok: status === 'passed' });
  }
  return { ok: failed.length === 0, failed, result: { results } };
}

// Only emit reviewed gate IDs. A summary never needs child output or operator details.
function summary(report) {
  const rows = report.result.results;
  assert.deepEqual(rows.map(row => row.id).sort(), [...required].sort());
  const names = (...statuses) => rows.filter(row => statuses.includes(row.status)).map(row => row.id).join(', ') || 'none';
  return [
    '## Live gates',
    'Passed — ' + names('passed'),
    'Failed — ' + names('failed', 'timed out'),
    'Skipped for missing operator inputs — ' + names('skipped'),
    'Partial coverage, public checks only — ' + names('partial'),
  ].join('\n\n') + '\n';
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    if (process.argv.length === 3 && process.argv[2] === '--summary') {
      const text = summary(JSON.parse(readFileSync(0, 'utf8')));
      if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, text);
      process.stdout.write(text);
    } else {
      assert.equal(process.argv.length, 2);
      const ledger = JSON.parse(readFileSync(root + 'live-gates.json', 'utf8'));
      const report = await runLedger(ledger, process.env, runGate);
      console.log(JSON.stringify(report));
      if (!report.ok) process.exitCode = 1;
    }
  } catch {
    console.error('Federation gate run aborted. Check the ledger, local install and HOME_URL.');
    process.exitCode = 1;
  }
}
