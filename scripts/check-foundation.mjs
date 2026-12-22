import './check-evaluation-install.mjs';
import { checkReleaseWorkers } from './check-worker.mjs';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';

checkReleaseWorkers();
const read = (file) => readFileSync(file, 'utf8');
const json = (file) => JSON.parse(read(file));
// The roster is optional. A public address, grant digest or service ID is not a signing key.
// Never print an offending line or include raw values in assertion failures.
function checkPublicData(path, roster = false) {
  const source = read(path);
  const privateField = /\b(?:eoa[_-]?private[_-]?key|private[_-]?key|custodian[_-]?(?:private[_-]?)?key|mnemonic|seed[_-]?phrase|demo[_-]?persona[_-]?keys)["']?\s*[:=]/i;
  const containsSecret = privateField.test(source) || /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(source);
  assert(!containsSecret && !(roster && /\b(?:0x)?[a-f0-9]{64}\b/i.test(source)), 'Remove credential material from ' + path);
}
if (existsSync('demo/personas.json')) checkPublicData('demo/personas.json', true);
checkPublicData('federation.yaml');
checkPublicData('apps/pap/binding.json');

function checkManifest(dir) {
  const pkg = json(dir + '/package.json');
  assert.equal(pkg.private, true, dir);
}
checkManifest('.');
for (const parent of ['apps', 'packages']) {
  if (!existsSync(parent)) continue;
  for (const name of readdirSync(parent)) {
    const dir = parent + '/' + name;
    if (existsSync(dir + '/package.json')) checkManifest(dir);
  }
}

function checkContainer(dir, keys) {
  checkManifest(dir);
  const docker = read(dir + '/Dockerfile');
  assert.match(docker, /^FROM node:[\w.-]+@sha256:[0-9a-f]{64}$/m);
  assert.match(docker, /^RUN npm ci /m);
  const lock = json(dir + '/package-lock.json').packages;
  const dependencies = json(dir + '/package.json').dependencies;
  assert.deepEqual(lock[''].dependencies, dependencies);
  for (const [name, version] of Object.entries(dependencies)) assert.equal(lock['node_modules/' + name].version, version);
  for (const [path, pkg] of Object.entries(lock)) if (path) assert.match(pkg.integrity, /^sha512-/, path);
  if (!keys) return;
  const notice = read(dir + '/THIRD_PARTY_NOTICES.md');
  assert(notice.includes('Copyright (c) 2026 Ethereum Foundation') && notice.includes('Permission is hereby granted'));
  assert(docker.includes('COPY THIRD_PARTY_NOTICES.md ./'));
  assert(docker.includes('sha256sum -c /keys.sha256'));
  const pins = read(dir + '/keys.sha256').trim().split('\n').map((line) => {
    assert.match(line, /^[0-9a-f]{64}  1k_(prepare|show)_(proving|verifying)\.key$/);
    return line.split('  ')[1];
  });
  assert.deepEqual(pins.sort(), keys.flatMap((type) => ['1k_prepare_' + type + '.key', '1k_show_' + type + '.key']).sort());
}

checkContainer('apps/door/verifier', ['verifying']);
assert(read('THIRD_PARTY_NOTICES.md').includes('Copyright Eemeli Aro'));

const appendix = read('apps/site/assets/dependency-licenses.txt');
const { createHash } = await import('node:crypto');
const lockDigest = createHash('sha256').update(read('pnpm-lock.yaml')).digest('hex');
assert(appendix.includes(read('apps/door/verifier/THIRD_PARTY_NOTICES.md').trim()), 'OpenAC notice is missing');
assert(appendix.includes('Dependency lock SHA-256 ' + lockDigest), 'Refresh dependency-licenses.txt and review upstream terms');

console.log('Foundation release checks passed for ' + json('package.json').name);
