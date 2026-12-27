// The agent that asks: make a request for ONE person's agent, serve it, take ONE answer, check it (spec 467 §3).
import { verifyPresentationSet, type PresentedCredentialCheck, type VerifyPresentationOptions } from '@agenticprimitives/verifiable-credentials';
import type { AuthorizationRequestRef } from './a2a.js';
import { REQUEST_SECONDS, REQUEST_TYP, didWebHost, randomToken, signRequest, type AskedCredential, type SignPort } from './request.js';

export interface OpenRequest { /** The agent we asked, a did:pkh account. */ holder: string; asked: AskedCredential[]; nonce: string; state: string; jwt: string; expiresAt: number }
export interface RequestStore {
  put(id: string, r: OpenRequest): Promise<void>;
  read(id: string): Promise<OpenRequest | null>;
  /** Remove and return it, atomically. The second caller gets null: an answer is taken once. */
  take(id: string): Promise<OpenRequest | null>;
}
export type TypedCheck = (Extract<PresentedCredentialCheck, { valid: true }> & { typeId: string }) | Extract<PresentedCredentialCheck, { valid: false }>;
export interface VerifierPorts {
  now(): number;
  store: RequestStore;
  signer: SignPort;
  verifyHolderKey: VerifyPresentationOptions['verifyHolderKey'];
  /** Issuer, signature, dates, CURRENT status, the type it is and the agent it is about. */
  verifyCredential(jwt: string): Promise<TypedCheck>;
}
export type Answer =
  | { outcome: 'presented'; holder: string; credentials: Record<string, Record<string, unknown>> }
  | { outcome: 'declined' }
  | { outcome: 'refused'; reason: string; asked?: string };

export function createVerifier(o: { did: string; keyId: string; basePath: string }, ports: VerifierPorts) {
  const host = didWebHost(o.did);
  if (!host || !/^(\/[A-Za-z0-9_-]+)+$/.test(o.basePath)) throw new TypeError('A verifier is a did:web with a path of its own');
  const base = `https://${host}${o.basePath}`, clientId = `decentralized_identifier:${o.did}`;
  const refuse = (reason: string, asked?: string): Answer => ({ outcome: 'refused', reason, ...(asked ? { asked } : {}) });
  return {
    clientId,
    /** `id` names the open request to our own code and is part of its address: 256 random bits, given to one agent. */
    async ask(holder: string, asked: readonly AskedCredential[]): Promise<{ id: string; authorizationRequest: AuthorizationRequestRef }> {
      const id = randomToken(), nonce = randomToken(), state = randomToken(), now = ports.now();
      const jwt = await signRequest({ did: o.did, keyId: o.keyId, signer: ports.signer, asked, responseUri: `${base}/${id}/answer`, now, nonce, state });
      await ports.store.put(id, { holder, asked: asked.map(({ id: q, typeId }) => ({ id: q, typeId })), nonce, state, jwt, expiresAt: now + REQUEST_SECONDS });
      return { id, authorizationRequest: { client_id: clientId, request_uri: `${base}/${id}` } };
    },
    /** GET request_uri. */
    async serve(id: string): Promise<{ status: number; contentType?: string; body?: string }> {
      const r = await ports.store.read(id);
      return r && ports.now() < r.expiresAt ? { status: 200, contentType: `application/${REQUEST_TYP}`, body: r.jwt } : { status: 404 };
    },
    /** POST response_uri. The HTTP answer is 200 for `presented` and `declined`, 400 for `refused`, never the reason. */
    async receive(id: string, form: URLSearchParams): Promise<Answer> {
      const r = await ports.store.take(id);
      if (!r) return refuse('no_open_request');
      if (ports.now() >= r.expiresAt) return refuse('request_expired');
      if (form.getAll('state').length !== 1 || form.get('state') !== r.state) return refuse('state_mismatch');
      if (form.has('error')) return form.get('error') === 'access_denied' && !form.has('vp_token') ? { outcome: 'declined' } : refuse('wallet_error');
      let token: unknown;
      try { token = form.getAll('vp_token').length === 1 ? JSON.parse(form.get('vp_token')!) : null; } catch { token = null; }
      if (!token || typeof token !== 'object' || Array.isArray(token)) return refuse('vp_token_malformed');
      const answers = token as Record<string, unknown>;
      if (Object.keys(answers).sort().join(' ') !== r.asked.map((a) => a.id).sort().join(' ')) return refuse('not_what_was_asked');
      const byQuery: Record<string, string> = {};
      for (const a of r.asked) {
        const v = answers[a.id];
        if (!Array.isArray(v) || v.length !== 1 || typeof v[0] !== 'string') return refuse('vp_token_malformed', a.id);
        byQuery[a.id] = v[0];
      }
      const typeOf = new Map<string, string>();
      const checked = await verifyPresentationSet(byQuery, { audience: clientId, nonce: r.nonce, now: ports.now(), verifyHolderKey: ports.verifyHolderKey,
        verifyCredential: async (jwt) => { const c = await ports.verifyCredential(jwt); if (c.valid) typeOf.set(c.credentialDigest, c.typeId); return c; } });
      if (!checked.valid) return refuse(checked.detail ? `${checked.reason}:${checked.detail}` : checked.reason, checked.query);
      // Somebody else's agent may hold perfectly good credentials. We asked this one.
      if (checked.holder !== r.holder) return refuse('not_the_agent_we_asked');
      const credentials: Record<string, Record<string, unknown>> = {};
      for (const a of r.asked) {
        const got = checked.credentials[a.id]!;
        if (got.length !== 1) return refuse('more_than_was_asked', a.id);
        if (typeOf.get(got[0]!.credentialDigest) !== a.typeId) return refuse('another_type', a.id);
        credentials[a.id] = got[0]!.credential;
      }
      return { outcome: 'presented', holder: checked.holder, credentials };
    },
  };
}
