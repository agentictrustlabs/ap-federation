#!/usr/bin/env tsx
// setup-predicate-issuer — ONE-TIME ceremony behind `gate:predicate-visitor` (spec 443 W5; Ring 0 zkID Z1–Z4). It makes
// the three parties the gate needs and anchors what must be anchored, saying every step out loud:
//
//   THE ISSUER (an SA of the estate, never a person — `credentials.issuers[<id>]` in the register):
//     1. a P-256 issuing key (held in .secrets, never committed) and its spec-304 facet document, signed by the issuer SA
//        through its custodian persona at the estate's Home (persona-sign; EIP-191 over the facet hash, which the
//        account's ERC-1271 answers for), checked through UniversalSignatureValidator before anything is written;
//     2. the facet ANCHORED on the issuer's chain: `AttestationRegistry.assertAssociation` with
//        `credentialType = keccak256("issuer-key-facet")`, subject = issuer = the SA, credentialHash = the facet hash —
//        the issuer SA's signature over the association digest, again through persona-sign; the uid recorded;
//     3. two test credentials issued to the holder's CUSTODIED device key (the SDK's SD-JWT issuer under OUR key): one
//        that stays live, one that is REVOKED here — submitted to the issuer's ledger, the row registered on neutral
//        ground (signer = the issuer SA; the delegate key anchors under its wire) and projected; the revoked one's
//        status presentation is kept from the sequence where it was live, then it is retired and the row re-anchored,
//        so the gate can show the chain refusing a status that was true yesterday.
//   THE HOLDER (a person of the estate, by handle, at her Home):
//     4. her standing `credential.present` wire to the gate's runtime key: ONE door, ONE predicate program (the door's
//        policy, compiled and digested the way the door does it), ONE issuer facet, 180 days — persona-sign at her Home.
//   Everything the gate replays nightly lands in .secrets/predicate-*.json; the public half (facet + attestation uid)
//   is printed as the YAML to paste under the issuer's `facets:` in federation.yaml.
//
//   set -a && . .secrets/ops.env && . .secrets/projector-akcs.env && set +a   # the attestation is SENT by the row's key-service key
//   npx tsx scripts/setup-predicate-issuer.mts --credential-types <type[,type]> [--issuer faithnet-gate-issuer] [--custodian-persona demo-admin]
//       [--issuer-home https://www.faithnet.me] [--holder alice] [--holder-home https://www.faithnet.me]
//       [--door https://door.ap-federation.faithnet.io] [--receiving-estate impact-agent]
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createPublicClient, encodeFunctionData, hashMessage, http, keccak256, toBytes, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { parse } from 'yaml';
import { anchorAccount } from '../apps/projector/src/config.js';
import { computeFacetHash, credentialDigestOfJwt, generateHolderSecret, type IssuerKeyFacetV1, type SignedIssuerKeyFacetV1 } from './lib/predicate-setup-deps.mts';
import { LocalEs256Signer } from '@agenticprimitives/key-custody';
import { parseDeviceArg, devicePublicJwk } from './lib/predicate-device-key.mts';
import { associationAttestationDigest, computeAttestationUid } from '@agenticprimitives/attestations';
import { sendAsAccount } from './lib/send-as-account.mts';
import { buildStandingWire, signedStandingWire, PRESENTATION_CAPABILITY, type EnforcerAddresses } from '@agenticprimitives/delegation';
import { generateDummyCredential } from 'openac-sdk/testing';
import { predicateDigestOf, type DoorCredentialPolicy } from './lib/predicate-holder.mts';
import { deploymentFor } from './lib/estate-deployment.mts';

const args = process.argv.slice(2);
const flag = (n: string) => (args.includes(`--${n}`) ? args[args.indexOf(`--${n}`) + 1] : undefined);
const ISSUER = flag('issuer') ?? 'faithnet-gate-issuer';
const CUSTODIAN = flag('custodian-persona') ?? 'demo-admin';
const ISSUER_HOME = (flag('issuer-home') ?? 'https://www.faithnet.me').replace(/\/$/, '');
// WHERE THE ISSUER'S USEROP IS BUILT AND SUBMITTED — a Home on the ISSUER'S chain. Defaults to the custodian's Home; a
// custodian whose Home runs on another chain (maya at impact-agent.me, hopechain) custodies a faithchain issuer, so its
// userOp goes through a faithchain Home (`--send-home https://www.faithnet.me`) and only the SIGNATURE comes from hers.
const SEND_HOME = (flag('send-home') ?? ISSUER_HOME).replace(/\/$/, '');
const HOLDER = flag('holder') ?? 'alice';
const HOLDER_HOME = (flag('holder-home') ?? 'https://www.faithnet.me').replace(/\/$/, '');
const DOOR = (flag('door') ?? 'https://door.ap-federation.faithnet.io').replace(/\/$/, '');
const RECEIVING = flag('receiving-estate') ?? 'impact-agent';
// THE CREDENTIAL TYPE(S) THIS KEY SIGNS (Ring 0 spec 445 / DATA-7) — SA-signed inside the facet. An openac proof reveals
// the issuer key and nothing of the credential, so the type is bound through the key: a verifier refuses a facet that
// declares none (`credential_type_unbound`) and one that declares a type it did not ask for (`credential_type_mismatch`).
// Stated by the operator, never defaulted: it must be the type the receiving door asks for (`credentialProofs.credentialTypes`).
const CREDENTIAL_TYPES = (flag('credential-types') ?? '').split(',').map((s) => s.trim()).filter(Boolean);
if (!CREDENTIAL_TYPES.length) throw new Error('--credential-types <type[,type]> is required: the credential type(s) this issuing key signs, SA-signed into the facet (Ring 0 spec 445 / DATA-7). There is no default.');

const fed = parse(readFileSync('federation.yaml', 'utf8')) as {
  registry: { chainId: number; address: Address };
  doors: Array<{ estate: string; url: string; credentialProofs?: DoorCredentialPolicy }>;
  credentials: { issuers: Array<{ id: string; estate: string; sa: Address; chainId: number; attestationRegistry: Address; universalSignatureValidator: Address; rpcEnv?: string; anchorKey?: { tenant: string; keyId: string } }> };
  estates: Array<{ id: string; chainId: number; homeChainId?: number; delegationManager?: Address }>;
};
const issuer = fed.credentials?.issuers?.find((i) => i.id === ISSUER) ?? (() => { throw new Error(`no issuer ${ISSUER} under credentials.issuers in federation.yaml`); })();
const door = fed.doors.find((d) => d.estate === RECEIVING && d.credentialProofs) ?? (() => { throw new Error(`no door for ${RECEIVING} with credentialProofs in federation.yaml`); })();
const policy = door.credentialProofs!;
{
  const asked = policy.credentialTypes ?? [];
  if (!asked.length) throw new Error(`doors[${RECEIVING}].credentialProofs.credentialTypes is not stated in federation.yaml — the door names the credential type(s) it asks for before an issuer signs a facet for them`);
  const stray = CREDENTIAL_TYPES.filter((t) => !asked.includes(t));
  if (stray.length) throw new Error(`--credential-types names ${stray.join(', ')}, which the door for ${RECEIVING} does not ask for (${asked.join(', ')}): every type a key signs must be one the verifier asked for, or the facet is refused (credential_type_mismatch)`);
}
const rpc = (process.env[issuer.rpcEnv ?? 'FEDERATION_RPC_URL'] ?? '').trim() || (() => { throw new Error(`${issuer.rpcEnv ?? 'FEDERATION_RPC_URL'} is not set (set -a && . .secrets/ops.env)`); })();
const chain = { id: issuer.chainId, name: `chain-${issuer.chainId}`, nativeCurrency: { name: 'ETH', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [rpc] } } } as const;
const pub = createPublicClient({ chain, transport: http(rpc) });
const VALIDATOR_ABI = [{ type: 'function', name: 'isValidSig', stateMutability: 'view', inputs: [{ name: 'signer', type: 'address' }, { name: 'hash', type: 'bytes32' }, { name: 'sig', type: 'bytes' }], outputs: [{ type: 'bool' }] }] as const;
const ATTESTATION_ABI = [
  { type: 'function', name: 'assertAssociation', stateMutability: 'nonpayable', inputs: [{ name: 'req', type: 'tuple', components: [
    { name: 'schemaId', type: 'bytes32' }, { name: 'credentialType', type: 'bytes32' }, { name: 'credentialHash', type: 'bytes32' }, { name: 'offchainCredentialStatusList', type: 'bytes32' },
    { name: 'subject', type: 'address' }, { name: 'issuer', type: 'address' }, { name: 'issuerSignature', type: 'bytes' }, { name: 'salt', type: 'uint256' }] }], outputs: [{ type: 'bytes32' }] },
  { type: 'function', name: 'isValid', stateMutability: 'view', inputs: [{ name: 'uid', type: 'bytes32' }], outputs: [{ type: 'bool' }] },
] as const;
// The enforcers a standing wire names: the CURRENT deployment on the issuer's chain, read from the pinned contracts release's
// manifest (the setup asserts the holder's home chain is this one). No address is typed here.
const DEP = deploymentFor(issuer.chainId);
const ENFORCERS: EnforcerAddresses = { delegationManager: DEP.delegationManager, timestamp: DEP.timestampEnforcer, value: DEP.valueEnforcer, allowedTargets: DEP.allowedTargetsEnforcer, allowedMethods: DEP.allowedMethodsEnforcer, digestBinding: DEP.digestBindingEnforcer, payment: DEP.paymentEnforcer };
const j = async (r: Response) => { const t = await r.text(); try { return JSON.parse(t); } catch { return { _raw: t.slice(0, 200) }; } };
const isValidSig = (signer: Address, hash: Hex, sig: Hex) => pub.readContract({ address: issuer.universalSignatureValidator, abi: VALIDATOR_ABI, functionName: 'isValidSig', args: [signer, hash, sig] }).catch(() => false);
/** persona-sign: EIP-191 over a 32-byte digest by the persona's custodian key; the SA's ERC-1271 answers for it. */
async function personaSign(home: string, handle: string, digest: Hex): Promise<{ signature: Hex; agent: Address }> {
  const signin = await j(await fetch(`${home}/connect/demo-signin`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ handle, client_id: 'demo-jp' }) }));
  const token: string = signin.homeSession; const agent = String(signin.agent ?? '').toLowerCase() as Address;
  if (!token || !/^0x[0-9a-f]{40}$/.test(agent)) throw new Error(`no session for ${handle} at ${home}: ${JSON.stringify(signin).slice(0, 200)}`);
  const signed = await j(await fetch(`${home}/connect/persona-sign`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ digest }) }));
  if (!signed.signature) throw new Error(`persona-sign refused for ${handle}: ${JSON.stringify(signed).slice(0, 200)}`);
  return { signature: signed.signature as Hex, agent };
}

mkdirSync('.secrets', { recursive: true });
const envFile = '.secrets/predicate-visitor.env';
const envText = existsSync(envFile) ? readFileSync(envFile, 'utf8') : '';
const envGet = (k: string) => new RegExp(`^${k}=(\\S+)`, 'm').exec(envText)?.[1];
// Z5: a SECOND issuer must not sign with the first one's key — the issuing key is scoped by issuer id (the first keeps its name).
const ISSUER_KEY_NAME = ISSUER === 'faithnet-gate-issuer' ? 'PREDICATE_ISSUER_P256_KEY' : `PREDICATE_ISSUER_P256_KEY_${ISSUER.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`;
const fresh = {
  [ISSUER_KEY_NAME]: envGet(ISSUER_KEY_NAME) ?? `0x${randomBytes(32).toString('hex')}`,
  ...(ISSUER_KEY_NAME !== 'PREDICATE_ISSUER_P256_KEY' && envGet('PREDICATE_ISSUER_P256_KEY') ? { PREDICATE_ISSUER_P256_KEY: envGet('PREDICATE_ISSUER_P256_KEY')! } : {}),
  PREDICATE_DEVICE_P256_KEY: envGet('PREDICATE_DEVICE_P256_KEY') ?? `0x${randomBytes(32).toString('hex')}`,
  PREDICATE_HOLDER_SECRET: envGet('PREDICATE_HOLDER_SECRET') ?? generateHolderSecret(),
  PREDICATE_RUNTIME_KEY: envGet('PREDICATE_RUNTIME_KEY') ?? `0x${randomBytes(32).toString('hex')}`,
  PREDICATE_HARNESS_KEY: envGet('PREDICATE_HARNESS_KEY') ?? `0x${randomBytes(32).toString('hex')}`,
};
// Merge into the env file: every line this ceremony does not own (the evidence key, the key-service token, another issuer's key) stays.
{
  const kept = (existsSync(envFile) ? readFileSync(envFile, 'utf8') : '').split('\n').filter((l) => l.trim() && !(l.split('=')[0]! in fresh));
  writeFileSync(envFile, [...kept, ...Object.entries(fresh).map(([k, v]) => `${k}=${v}`)].join('\n') + '\n', { mode: 0o600 });
}
const issuerKey = new LocalEs256Signer({ privateKeyHex: fresh[ISSUER_KEY_NAME] as string });
// --device local (the scalar in env) or --device akcs:<keyId> (the key service's P-256 key, Z6): the credential binds to its public JWK.
const deviceRef = parseDeviceArg(flag('device'), (k) => (fresh as Record<string, string | undefined>)[k] ?? envGet(k) ?? (() => { throw new Error(`${k} is not set`); })());
const runtime = privateKeyToAccount(fresh.PREDICATE_RUNTIME_KEY as Hex);
const harness = privateKeyToAccount(fresh.PREDICATE_HARNESS_KEY as Hex);
console.log(`issuer ${issuer.id}: SA ${issuer.sa} on eip155:${issuer.chainId} · custodian persona ${CUSTODIAN} at ${ISSUER_HOME}\nholder ${HOLDER} at ${HOLDER_HOME} · runtime key ${runtime.address} · harness key ${harness.address}\ndoor ${DOOR} (in front of ${RECEIVING}) asks ${JSON.stringify(policy.predicates)} over [${policy.claimSchema.join(', ')}]`);

// ── 1. the facet ──
const recordFile = `.secrets/predicate-issuer-${issuer.id}.json`;
const onFile = existsSync(recordFile) ? JSON.parse(readFileSync(recordFile, 'utf8')) as { keyId: string; document: SignedIssuerKeyFacetV1; attestation: Hex; salt: string; schemaId: Hex } : null;
// RE-PUBLISH (spec 445 / DATA-7): a facet on file that declares other credential types than asked — or none, as every
// facet signed before 2026-11-10 — is not kept. The same key gets a NEW facet document (new hash, new SA signature, new
// attestation); the old attestation stays on chain and names a facet no verifier accepts any more.
const sameTypes = (f: IssuerKeyFacetV1 | undefined) => { const t = (f as { credentialTypes?: string[] } | undefined)?.credentialTypes ?? []; return t.length === CREDENTIAL_TYPES.length && CREDENTIAL_TYPES.every((x) => t.includes(x)); };
const republish = !!onFile?.document && !sameTypes(onFile.document.facet);
if (republish) console.log(`facet on file declares [${((onFile!.document.facet as { credentialTypes?: string[] }).credentialTypes ?? []).join(', ') || 'no credential types'}]; re-publishing it for [${CREDENTIAL_TYPES.join(', ')}] — a new facet hash, signature and attestation`);
const record = republish ? null : onFile;
const priorKeyFacet = republish ? onFile!.document.facet : null;
const keyId = onFile?.keyId ?? `issuer-key:sd-jwt:${issuer.id}-1`;
const jwk = issuerKey.publicJwk();
const facet: IssuerKeyFacetV1 = record?.document.facet ?? { type: 'IssuerKeyFacetV1', subjectAgent: issuer.sa.toLowerCase() as Hex, keyId, suite: 'es256-sd-jwt', publicKeyJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, kid: jwk.kid }, credentialTypes: CREDENTIAL_TYPES, validFrom: priorKeyFacet?.validFrom ?? new Date().toISOString() } as IssuerKeyFacetV1;
if (facet.publicKeyJwk?.x !== jwk.x || facet.publicKeyJwk?.y !== jwk.y) throw new Error(`${recordFile} holds a facet for another key than ${envFile}'s — remove one of them, deliberately`);
const facetHash = await computeFacetHash(facet);
const facetDigest = `0x${facetHash.slice(7)}` as Hex;
let document = record?.document ?? null;
if (!document) {
  const { signature, agent } = await personaSign(ISSUER_HOME, CUSTODIAN, facetDigest);
  const ok = await isValidSig(issuer.sa, facetDigest, signature);
  if (!ok) throw new Error(`the facet signature by ${CUSTODIAN} (${agent}) does not validate for the issuer SA ${issuer.sa} on eip155:${issuer.chainId} — is ${CUSTODIAN}'s key a custodian of that agent?`);
  document = { facet, facetHash, signature };
  console.log(`facet ${keyId}: thumbprint ${jwk.kid} · hash ${facetHash} · signed by the issuer SA (custodian ${CUSTODIAN}, verified through the validator)`);
} else console.log(`facet ${keyId}: kept (hash ${facetHash})`);

// ── 2. the attestation ──
const ISSUER_KEY_FACET_TYPE = keccak256(toBytes('issuer-key-facet'));
const SCHEMA_ID = keccak256(toBytes('ap.issuer-key-facet.v1'));
let attestation = record?.attestation ?? null;
let salt = record?.salt ?? null;
if (!attestation) {
  const STATUS_LIST = `0x${'00'.repeat(32)}` as Hex; // the issuer names its own revocation channel inside the digest it signs (REG-8); none for a facet
  const saltN = BigInt(`0x${randomBytes(16).toString('hex')}`);
  const digest = associationAttestationDigest({ subject: issuer.sa, issuer: issuer.sa, schemaId: SCHEMA_ID, credentialType: ISSUER_KEY_FACET_TYPE, credentialHash: facetDigest, offchainCredentialStatusList: STATUS_LIST, chainId: BigInt(issuer.chainId), verifyingContract: issuer.attestationRegistry });
  const { signature } = await personaSign(ISSUER_HOME, CUSTODIAN, digest);
  // REG-8 (Ring 0 spec 445 / generation 4): the call is SENT BY the subject — the issuer's own Smart Agent, through its Home
  // (the custodian signs the UserOperation) — and `offchainCredentialStatusList` is inside the digest the issuer signed.
  const req = { schemaId: SCHEMA_ID, credentialType: ISSUER_KEY_FACET_TYPE, credentialHash: facetDigest, offchainCredentialStatusList: STATUS_LIST, subject: issuer.sa, issuer: issuer.sa, issuerSignature: signature, salt: saltN };
  await pub.simulateContract({ address: issuer.attestationRegistry, abi: ATTESTATION_ABI, functionName: 'assertAssociation', args: [req], account: issuer.sa });
  const tx = await sendAsAccount({ home: SEND_HOME, sender: issuer.sa, call: { to: issuer.attestationRegistry, data: encodeFunctionData({ abi: ATTESTATION_ABI, functionName: 'assertAssociation', args: [req] }) }, sign: async (d) => (await personaSign(ISSUER_HOME, CUSTODIAN, d)).signature });
  await pub.waitForTransactionReceipt({ hash: tx });
  attestation = computeAttestationUid({ subject: issuer.sa, party2: `0x${'00'.repeat(20)}`, issuer: issuer.sa, credentialType: ISSUER_KEY_FACET_TYPE, credentialHash: facetDigest, refUID: `0x${'00'.repeat(32)}`, salt: saltN });
  salt = saltN.toString();
  const live = await pub.readContract({ address: issuer.attestationRegistry, abi: ATTESTATION_ABI, functionName: 'isValid', args: [attestation] });
  if (!live) throw new Error(`the attestation ${attestation} is not valid after tx ${tx} — the uid recomputation disagrees with the contract`);
  console.log(`attestation ${attestation} anchored on ${issuer.attestationRegistry} (tx ${tx}): subject = issuer = ${issuer.sa}, type issuer-key-facet, hash ${facetDigest}`);
} else console.log(`attestation ${attestation}: kept (isValid ${await pub.readContract({ address: issuer.attestationRegistry, abi: ATTESTATION_ABI, functionName: 'isValid', args: [attestation] })})`);
writeFileSync(recordFile, JSON.stringify({ keyId, document, attestation, salt, schemaId: SCHEMA_ID, issuer: issuer.id, sa: issuer.sa, chainId: issuer.chainId }, null, 2) + '\n', { mode: 0o600 });

// ── 3. two credentials: one to keep, one to revoke ──
const credFile = '.secrets/predicate-credential.json';
const revokedFile = '.secrets/predicate-credential-revoked.json';
const dev = await devicePublicJwk(deviceRef, (k) => envGet(k) ?? (() => { throw new Error(`${k} is not set`); })());
console.log(`device key: ${deviceRef.kind === 'akcs' ? `managed by the key service (${deviceRef.keyId})` : 'local scalar'} · thumbprint ${dev.kid}`);
// THE CLAIMS FOLLOW THE DOOR'S CLAIM SCHEMA (slot = claim), so a credential this issuer makes is the layout the door
// accepts: `age` as given; `member` = 1 (Z5: the organization vouches for the membership); `roc_birthday` fixed; anything
// else zero. Seven-digit values, as the suite requires.
const claimValue = (name: string, age: string): string => name === 'age' ? age : name === 'member' ? '0000001' : name === 'roc_birthday' ? '0900101' : '0000000';
const issue = (age: string) => {
  const claimList = policy.claimSchema.map((key) => ({ key, value: claimValue(key, age) }));
  const c = generateDummyCredential({ size: '1k', claims: claimList, deviceKey: { kty: 'EC', crv: 'P-256', x: dev.x, y: dev.y }, issuerPrivateKey: (fresh[ISSUER_KEY_NAME] as string).slice(2) });
  if (c.issuerPublicKey.x !== jwk.x || c.issuerPublicKey.y !== jwk.y) throw new Error('the SDK issued under another key than the facet names');
  return { issuerKeyId: keyId, jwt: c.jwt, disclosures: c.disclosures, issuerPublicKeyJwk: c.issuerPublicKey, device: deviceRef, digest: credentialDigestOfJwt(c.jwt), claims: Object.fromEntries(claimList.map((c) => [c.key, c.value])) };
};
const projector = (...a: string[]) => execFileSync('pnpm', ['-s', 'projector', ...a], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim();
const haveBoth = existsSync(credFile) && existsSync(revokedFile);
if (!haveBoth) {
  const live = issue('0000021'); const revoked = issue('0000030');
  writeFileSync(credFile, JSON.stringify(live, null, 2) + '\n', { mode: 0o600 });
  console.log(`credential (kept): ${live.digest} — age 21, bound to device ${dev.kid}`);
  console.log(projector('submit', '--issuer', issuer.id, '--digest', live.digest, '--by', 'setup-predicate-issuer', '--source', 'gate-setup'));
  console.log(projector('submit', '--issuer', issuer.id, '--digest', revoked.digest, '--by', 'setup-predicate-issuer', '--source', 'gate-setup (to be revoked)'));
  const status = projector('status', '--issuer', issuer.id);
  if (/signer\s+not registered/.test(status)) console.log(projector('register', '--issuer', issuer.id));
  console.log(projector('project', '--issuer', issuer.id));
  // The revoked credential's status, from the sequence where it was live — what a holder would keep and replay.
  const out = `.submissions/status-revoked-${Date.now()}.json`;
  projector('present-status', '--issuer', issuer.id, '--digest', revoked.digest, '--audience', DOOR, '--nonce', 'setup-placeholder', '--out', out);
  const staleStatus = JSON.parse(readFileSync(out, 'utf8')) as { sequence: number };
  console.log(projector('retire', '--issuer', issuer.id, '--digest', revoked.digest, '--reason', 'gate setup: the credential the gate shows refused as revoked'));
  console.log(projector('project', '--issuer', issuer.id));
  writeFileSync(revokedFile, JSON.stringify({ ...revoked, staleStatus, revokedAtSequence: staleStatus.sequence + 1 }, null, 2) + '\n', { mode: 0o600 });
  console.log(`credential (revoked): ${revoked.digest} — live at sequence ${staleStatus.sequence}, absent from ${staleStatus.sequence + 1}; its old status is kept for the gate's twin`);
} else console.log(`credentials: kept (${credFile}, ${revokedFile})`);

// ── 4. the holder's standing wire ──
const wireFile = '.secrets/predicate-standing-wire.json';
if (!existsSync(wireFile)) {
  // THE HOLDER'S chain, not the issuer's estate's (Z5: the issuer may be another estate's org while the holder stays home).
  const estate = (fed.estates as Array<{ id: string; chainId: number; homeChainId?: number; home?: string; delegationManager?: Address }>).find((e) => (e.home ?? '').replace(/\/$/, '') === HOLDER_HOME) ?? fed.estates.find((e) => e.id === issuer.estate)!;
  const chainId = estate.homeChainId ?? estate.chainId;
  if (chainId !== issuer.chainId) throw new Error(`the holder's home chain (${chainId}) is not the issuer's (${issuer.chainId}) — this setup assumes one chain for the wire's enforcers`);
  if (estate.delegationManager && estate.delegationManager.toLowerCase() !== ENFORCERS.delegationManager.toLowerCase()) throw new Error(`federation.yaml names DelegationManager ${estate.delegationManager} for ${estate.id}; the pinned contracts release's manifest for chain ${chainId} (generation ${DEP.generation}) names ${ENFORCERS.delegationManager} — one of them is stale, nothing written`);
  const predicateDigest = predicateDigestOf(policy.predicates);
  const signin = await j(await fetch(`${HOLDER_HOME}/connect/demo-signin`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ handle: HOLDER, client_id: 'demo-jp' }) }));
  const holderAgent = String(signin.agent ?? '').toLowerCase() as Address;
  if (!/^0x[0-9a-f]{40}$/.test(holderAgent)) throw new Error(`demo-signin did not name ${HOLDER}'s agent at ${HOLDER_HOME}`);
  const { standing } = buildStandingWire({ template: 'present-as-me', delegator: holderAgent, delegate: runtime.address, capability: PRESENTATION_CAPABILITY, presentation: { audiences: [DOOR], predicateDigests: [predicateDigest], issuerKeyIds: [keyId] }, validForSeconds: 180 * 86_400, enforcers: ENFORCERS, chainId, delegationManager: ENFORCERS.delegationManager });
  const { signature } = await personaSign(HOLDER_HOME, HOLDER, standing.ref);
  const ok = await isValidSig(holderAgent, hashMessage({ raw: standing.ref }), signature);
  if (!ok) throw new Error(`the standing wire's signature does not validate for ${HOLDER} (${holderAgent}) — nothing written`);
  writeFileSync(wireFile, JSON.stringify({ ...signedStandingWire(standing, signature), holder: HOLDER, holderHome: HOLDER_HOME, door: DOOR, predicateDigest, issuerKeyId: keyId, issuedAt: new Date().toISOString() }, null, 2) + '\n', { mode: 0o600 });
  console.log(`standing wire ${standing.ref}: ${HOLDER} (${holderAgent}) → runtime ${runtime.address} · credential.present · audience ${DOOR} · predicate ${predicateDigest} · issuer ${keyId} · 180 days`);
} else console.log(`standing wire: kept (${wireFile})`);

// ── 5. the public half, for the register ──
console.log(`\npaste under credentials.issuers[${issuer.id}].facets in federation.yaml:\n` + [
  `        - keyId: ${keyId}`,
  `          thumbprint: ${jwk.kid}`,
  `          attestation: "${attestation}"`,
  `          revocationRoot: projection`,
  `          document:`,
  `            facet: ${JSON.stringify(document!.facet)}`,
  `            facetHash: ${document!.facetHash}`,
  `            signature: "${document!.signature}"`,
].join('\n'));
console.log(`\nnext: paste the facet, \`pnpm check:federation\`, deploy the door (pnpm door:deploy) with VERIFIER_SECRET set, then \`pnpm gate:predicate\``);
