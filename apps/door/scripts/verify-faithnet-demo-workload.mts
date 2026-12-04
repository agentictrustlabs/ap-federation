// Spec 450 M3. One approved public enrollment for Alice, followed by a native request at the Faithnet receiver.
// The WebCrypto private key is non-extractable. Re-running cannot replace a previous enrollment.
import assert from 'node:assert/strict';
import { createPublicClient, http, parseAbi, type Hex } from 'viem';
import { agentProfileResolverAbi, CLIENT_KEYS, buildSetClientKeysCall, clientKeyRecordRow, decodeClientKeys } from '@agenticprimitives/agent-profile';
import { buildExecuteBatchCallData } from '@agenticprimitives/agent-account';
import { bindClientKey, ephemeralEs256Key, signHttpRequest, CLIENT_KEY_BINDING_HEADER } from '../../../packages/personal-agent-client/src/http-signature.ts';

const home = 'https://www.faithnet.me';
const runtime = 'https://a2a.faithnet.io';
const origin = 'https://door-faithnet.ap-federation.faithnet.io';
const account = '0x3d5d90c8f34cdb2af7fbf056b9a131e201421bd3';
const resolver = '0xc86d67D5ef2ed185e26a5f97f63e506CdA4e45C1';
const chainId = 34348;
const client = createPublicClient({ transport: http(runtime + '/rpc'), cacheTime: 0 });
const readKeys = () => client.readContract({ address: resolver, abi: agentProfileResolverAbi, functionName: 'getStringProperty', args: [account, CLIENT_KEYS] });
async function read(url: string, init: RequestInit = {}) {
  const res = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(45_000) });
  if (!res.ok) throw new Error(new URL(url).pathname + ' HTTP ' + res.status);
  return res.json();
}
const post = (url: string, data: unknown, headers: Record<string, string> = {}) =>
  read(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(data) });

assert.equal(await client.getChainId(), chainId);
const health = await read(origin + '/health');
assert.ok(health.ok && health.configured && health.receivingEstate === 'faithnet' && health.estateIdentity);
const roster = await read(runtime + '/workload-identities/published');
const agentId = 'eip155:' + chainId + ':' + account;
const listed = roster.identities.find((r: { agentId: string }) => r.agentId === agentId);
assert.ok(listed && roster.estate === 'faithnet');
const initial = await readKeys();
const priorKeys = initial ? decodeClientKeys(initial)?.keys : [];
assert.ok(priorKeys, 'Malformed resolver record');
if (priorKeys.length) {
  const previous = process.argv.indexOf('--after-expired-enrollment');
  const hash = previous === -1 ? '' : process.argv[previous + 1];
  assert.match(hash, /^0x[0-9a-f]{64}$/i, 'A retry requires the receipt of the expired enrollment');
  const receipt = await client.getTransactionReceipt({ hash: hash as Hex });
  const at = (blockNumber: bigint) => client.readContract({ address: resolver, abi: agentProfileResolverAbi, functionName: 'getStringProperty', args: [account, CLIENT_KEYS], blockNumber });
  assert.ok(receipt.status === 'success' && priorKeys.length === 1 && priorKeys[0].scope === 'workload' && priorKeys[0].clientId === origin &&
    priorKeys[0].notAfter < Math.floor(Date.now() / 1000) && await at(receipt.blockNumber) === initial && !await at(receipt.blockNumber - 1n),
    'Only the original expired demo enrollment can be retried');
}
assert.ok(process.argv.includes('--enroll-alice'), 'Explicit --enroll-alice required for a public test-chain record');
const login = await post(home + '/connect/demo-signin', { handle: 'alice', client_id: 'demo-web' });
assert.equal(login.agent?.toLowerCase(), account);
assert.equal(typeof login.homeSession, 'string');
const authorization = 'Bearer ' + login.homeSession;
const self = await read(runtime + '/workload-identities/me', { headers: { authorization } });
assert.equal(self.identifier, listed.identifier);
assert.equal(self.agentId, agentId);
const sign = async (digest: Hex): Promise<Hex> => {
  const signed = await post(home + '/connect/persona-sign', { digest }, { authorization });
  assert.match(signed.signature, /^0x[0-9a-f]+$/i);
  return signed.signature;
};
const custodyEpoch = Number(await client.readContract({ address: account, abi: parseAbi(['function custodyEpoch() view returns (uint64)']), functionName: 'custodyEpoch' }));
const key = await ephemeralEs256Key();
const { signed, header } = await bindClientKey({ chainId, account, key, signDigest: sign, scope: 'workload', clientId: origin, custodyEpoch, ttlSeconds: 240 });
const record = { v: 1 as const, keys: [...priorKeys, clientKeyRecordRow(signed.binding)] };
const call = buildSetClientKeysCall({ profileResolver: resolver, agent: account, clientKeys: record });
const callData = buildExecuteBatchCallData([{ ...call, value: 0n }]);
const csrf = await fetch(home + '/a2a/auth/csrf', { redirect: 'error', headers: { origin: home } });
assert.ok(csrf.ok);
const headers = { authorization, origin: home, cookie: (csrf.headers.get('set-cookie') ?? '').split(';')[0], 'x-csrf-token': (await csrf.json()).token };
assert.ok(headers.cookie && headers['x-csrf-token']);
const built = await post(home + '/a2a/account/build-call-userop', { sender: account, callData, session: login.homeSession }, headers);
assert.ok(built.ok && built.userOpHash && built.userOp.sender.toLowerCase() === account && built.userOp.callData === callData);
const signature = await sign(built.userOpHash);
assert.equal(await readKeys(), initial, 'Resolver changed during enrollment');
const submitted = await post(home + '/a2a/account/submit-call-userop', { userOp: { ...built.userOp, signature }, session: login.homeSession }, headers);
assert.ok(submitted.ok && /^0x[0-9a-f]{64}$/i.test(submitted.transactionHash), 'Enrollment transaction has no confirmed hash');
console.error('Faithnet demo registry transaction', submitted.transactionHash);
const receipt = await client.waitForTransactionReceipt({ hash: submitted.transactionHash, timeout: 45_000 });
assert.equal(receipt.status, 'success');
assert.deepEqual(decodeClientKeys(await readKeys()), record);
const url = origin + '/federation/workload/verify';
const body = '{}';
const presentation = { 'content-type': 'application/json', [CLIENT_KEY_BINDING_HEADER]: header };
const proof = await signHttpRequest({ method: 'POST', url, headers: presentation, body }, key);
const response = await fetch(url, { method: 'POST', redirect: 'error', headers: { ...presentation, ...proof }, body, signal: AbortSignal.timeout(30_000) });
if (!response.ok) {
  const reason = await response.json().catch(() => ({}));
  throw new Error('Faithnet workload verification HTTP ' + response.status + ' ' + String(reason.error ?? 'unknown').slice(0,80));
}
assert.match(response.headers.get('cache-control') ?? '', /no-store/);
const { transport } = await response.json();
assert.equal(transport.subject, listed.identifier);
assert.equal(transport.holderKeyThumbprint, key.kid);
assert.equal(transport.custodyEpoch, custodyEpoch);
assert.equal(transport.mechanism, 'erc1271-client-key-rfc9421');
assert.equal(transport.bindingExpiresAt, signed.binding.notAfter);
const observedAt = new Date();
assert.ok(transport.requestExpiresAt * 1000 >= observedAt.getTime() && transport.requestExpiresAt <= transport.bindingExpiresAt);
console.log(JSON.stringify({ observedAt, estate: 'faithnet', chainId, fixture: 'alice', resolver, registryTransaction: receipt.transactionHash,
  block: Number(receipt.blockNumber), blockHash: receipt.blockHash, receiver: url, status: response.status, ...transport }, null, 2));
