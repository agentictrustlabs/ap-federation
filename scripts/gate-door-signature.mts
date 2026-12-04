#!/usr/bin/env tsx
// gate-door-signature — STRICT RFC 9421 AT EVERY FEDERATION DOOR, live (audit B9 / AIMS W2 F2, 2026-12-04).
//
// A fresh visitor — an ephemeral account, an ephemeral P-256 client key and a one-hour `ClientKeyBindingV1` it signs itself,
// all made by `@ap-federation/personal-agent-client`, the code a person's agent uses — knocks at each door in the register.
// It holds no grant and cites no evidence, so a knock that gets through the signature is AUTHENTICATED and then refused at
// admission (NO_AFFIRMATIVE_OPINION, with a receipt): that 403 is how this gate tells "the signature passed" from "the
// signature failed" (401, stage http-signature) without holding any operator key.
//
// Proves: the public routes answer unsigned; a correctly signed knock passes the signature and the request proof.
// Twins (each refused 401 at stage http-signature): unsigned; the same signed request sent twice (replayed nonce); the body
// changed after signing (content-digest); signed for the OTHER door and sent here (@authority); created two minutes ago
// (stale); a request proof by another account than the one the client key is bound to; an unsigned write (present).
//
//   npx tsx scripts/gate-door-signature.mts            # every door in federation.yaml; FEDERATION_DOOR_URL=<one door> for one
// Needs: nothing but the network — no RPC, no secret. Each run leaves one DENY receipt per door (the valid knock's).
import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';
import { requestProofDigest, sha256Of, type AgenticRequestProofClaims } from '@agenticprimitives/admission';
import { signHttpRequest, CLIENT_KEY_BINDING_HEADER } from '../packages/personal-agent-client/src/http-signature.ts';
import { clientKeyFor } from './lib/door-signing.mts';

const fed = parse(readFileSync('federation.yaml', 'utf8')) as { registry: { chainId: number }; doors: Array<{ estate: string; url: string }> };
const doors = process.env.FEDERATION_DOOR_URL ? [process.env.FEDERATION_DOOR_URL.replace(/\/$/, '')] : [...new Set(fed.doors.map((d) => d.url.replace(/\/$/, '')))];
const CHAIN = fed.registry.chainId;
const checks: { name: string; ok: boolean; detail: string }[] = [];
const check = (name: string, ok: boolean, detail = '') => { checks.push({ name, ok, detail }); console.log(`${ok ? '✓' : '✗'} ${name}${detail ? ` — ${detail}` : ''}`); };
const b64url = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
const j = async (r: Response) => { const t = await r.text(); try { return JSON.parse(t) as Record<string, any>; } catch { return { _raw: t.slice(0, 120) }; } };

async function proof(who: PrivateKeyAccount, door: string, path: string, body: string): Promise<string> {
  const now = Math.floor(Date.now() / 1000); const agent = `eip155:${CHAIN}:${who.address.toLowerCase()}`;
  const claims: AgenticRequestProofClaims = { schemaVersion: '1', principalAgentId: agent, actingAgentId: agent, runtimeId: 'urn:ap:runtime:ap-federation:gate-door-signature', sessionKeyId: who.address.toLowerCase(), delegationRefs: [], audience: door, issuedAt: now, expiresAt: now + 120, replayId: crypto.randomUUID(), http: { method: 'POST', authority: new URL(door).host, pathAndQuery: path, bodySha256: await sha256Of(body) }, a2a: { protocolVersion: '1.0', protocolBinding: 'HTTP+JSON', operation: 'SendMessage' } };
  return b64url({ claims, signature: await who.signMessage({ message: await requestProofDigest(claims) }) });
}
/** A knock as `me`, signed with my bound key; `mutate` turns it into a twin. Returns the exact request so it can be re-sent. */
async function knock(door: string, me: PrivateKeyAccount, o: { proofBy?: PrivateKeyAccount; signFor?: string; signAt?: number; unsigned?: boolean } = {}) {
  const path = '/federation/knock';
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'SendMessage', params: { message: { messageId: crypto.randomUUID(), role: 'ROLE_USER', parts: [{ text: 'A signed visitor with nothing to show says hello.' }] } } });
  const { key, header } = await clientKeyFor(me, CHAIN, `https://${new URL(door).host}`);
  const headers: Record<string, string> = { 'content-type': 'application/json', 'x-ap-request-proof': await proof(o.proofBy ?? me, door, path, body), [CLIENT_KEY_BINDING_HEADER]: header };
  const sig = o.unsigned ? {} : await signHttpRequest({ method: 'POST', url: `${o.signFor ?? door}${path}`, headers, body }, key, o.signAt ? { now: o.signAt } : {});
  return { url: `${door}${path}`, headers: { ...headers, ...sig }, body };
}
const send = async (k: { url: string; headers: Record<string, string>; body: string }) => { const r = await fetch(k.url, { method: 'POST', headers: k.headers, body: k.body }); return { status: r.status, receipt: r.headers.get('x-ap-admission-receipt'), json: await j(r) }; };
const refusedAtSignature = (r: { status: number; json: Record<string, any> }) => r.status === 401 && r.json.stage === 'http-signature';

for (const door of doors) {
  console.log(`\n━━ ${door} ━━`);
  const me = privateKeyToAccount(generatePrivateKey()); const other = privateKeyToAccount(generatePrivateKey());
  const otherDoor = doors.find((d) => d !== door) ?? 'https://door.example.invalid';
  const health = await j(await fetch(`${door}/health`));
  check('public: /health answers unsigned', health.ok === true, String(health.boundaryId ?? ''));
  const ch = await fetch(`${door}/federation/challenge`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ subject: me.address }) });
  check('public: a challenge is issued unsigned (stateless; useless without the subject\'s own signatures)', ch.status === 200, String(ch.status));

  const valid = await knock(door, me);
  const v = await send(valid);
  check('a knock signed by a key the acting agent bound passes the signature and the request proof, then admission judges it (nothing cited ⇒ 403 at admission, with a receipt)', v.status === 403 && (v.json.reasonCodes ?? []).includes('NO_AFFIRMATIVE_OPINION') && /^rcpt-/.test(String(v.receipt ?? '')), `${v.status} ${JSON.stringify(v.json.reasonCodes ?? v.json.error)}`);
  const replay = await send(valid);
  check('TWIN replayed: the same signed request again is refused at the signature (its nonce is spent)', refusedAtSignature(replay), `${replay.status} ${replay.json.error ?? ''}`);

  const unsigned = await send(await knock(door, me, { unsigned: true }));
  check('TWIN unsigned: refused 401 authentication_required at the signature', unsigned.status === 401 && unsigned.json.error === 'authentication_required' && unsigned.json.stage === 'http-signature', `${unsigned.status} ${unsigned.json.error ?? ''}`);
  const tampered = await knock(door, me); tampered.body = tampered.body.replace('says hello', 'asks to be paid');
  const t = await send(tampered);
  check('TWIN tampered: the body changed after signing is refused (content-digest)', refusedAtSignature(t), `${t.status} ${t.json.error ?? ''}`);
  const elsewhere = await send(await knock(door, me, { signFor: otherDoor }));
  check('TWIN another door\'s signature: a request signed for another @authority is refused here', refusedAtSignature(elsewhere), `${elsewhere.status} ${elsewhere.json.error ?? ''}`);
  const stale = await send(await knock(door, me, { signAt: Math.floor(Date.now() / 1000) - 120 }));
  check('TWIN stale: a signature created two minutes ago is refused (strict lifetime 60 s)', refusedAtSignature(stale), `${stale.status} ${stale.json.error ?? ''}`);
  const notMine = await send(await knock(door, me, { proofBy: other }));
  check('TWIN not bound to the caller: a request proof by another account than the key\'s binding names is refused', refusedAtSignature(notMine), `${notMine.status} ${notMine.json.error ?? ''}`);
  const present = await fetch(`${door}/federation/present`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ presentation: {} }) });
  const pj = await j(present);
  check('TWIN an unsigned write: POST /federation/present without a signature is refused', present.status === 401 && pj.stage === 'http-signature', `${present.status} ${pj.error ?? ''}`);
}

const failed = checks.filter((c) => !c.ok);
console.log(failed.length ? `\nDOOR SIGNATURE GATE RED · ${failed.length} of ${checks.length} failed` : `\nDOOR SIGNATURE GATE GREEN · ${checks.length} checks across ${doors.length} door(s), incl. ${doors.length * 7} refusals`);
process.exit(failed.length ? 1 : 0);
