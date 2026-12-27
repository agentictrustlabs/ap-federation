// Spec 462 §5.2. This service component sits behind the authenticated
// federation door. Only the issuer can consume a successful challenge.
import { MailboxChallenges } from './storage.js';
export { MailboxChallenges, type TemporarySql } from './storage.js';

export type Operation = 'send' | 'confirm' | 'resume';
export interface Connection {
  // Opaque, independent references supplied by the authenticated vault lookup.
  request: string;
  /** Authenticated CAIP-10 when this request also offers a portable credential. */
  subject?: string;
  holder: string;
  mailboxVersion: string;
  estate: string;
  origin: string;
  audience: string;
  validUntil: number;
  limits: { destination: string; holder: string; source: string };
}
export interface Observation {
  operationId: string;
  issuer: string;
  purpose: 'email.connect';
  request: string;
  holder: string;
  estate: string;
  origin: string;
  audience: string;
  mailboxVersion: string;
  verifiedAt: number;
  expiresAt: number;
}
export interface Handoff {
  receiptRef: string;
  offerRef: string;
  /**
   * Spec 463 §3.3. The signed receipt and credential this challenge produced,
   * for the holder whose proof was just redeemed. Present only when the
   * issuer's own release gate passed. The holder verifies both independently.
   */
  delivered?: {receipt: string; credential: string};
}
export interface ServicePorts<Proof> {
  issuer: string;
  challenges: MailboxChallenges;
  /** Verify the actual holder proof, purpose, origin, action and challenge. Read the current
   * private request, check consent, and derive abuse buckets independently on every call. */
  authorize(proof: Proof, action: { operation: Operation; challenge?: string; issuer: string; purpose: 'email.connect' }): Promise<Connection | null>;
  /** Fixed template to the exact immutable mailbox version. The only boundary that receives the code. */
  sendCode(mailboxVersion: string, code: string): Promise<void>;
  /** Authoritative vault operation, idempotent by operationId and connection request. Recheck the
   * issuer wire and current consent. Store the observation and schedule both outputs atomically. */
  recordOnce(observation: Readonly<Observation>): Promise<Handoff>;
  now?: () => number;
  /** Private, low-cardinality stage names for the operator. Never a code, address, proof or reference. */
  trace?(stage: string): void;
}

const purpose = 'email.connect' as const;
const opaque = (s: unknown): s is string => typeof s === 'string' && /^[a-zA-Z0-9_-]{22,128}$/.test(s);
const ttl = 300_000;
function randomId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(24)), n => n.toString(16).padStart(2, '0')).join('');
}
function verificationCode(): string {
  // Uniform eight-digit codes, including leading zeroes.
  let n: number;
  do { n = crypto.getRandomValues(new Uint32Array(1))[0]!; } while (n >= 4_200_000_000);
  return String(n % 100_000_000).padStart(8, '0');
}
async function digest(parts: string[]): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify(parts)));
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}
export function validConnection(c: Connection, now: number): boolean {
  if (!Number.isSafeInteger(now) || now < 0 || !Number.isSafeInteger(c.validUntil) || c.validUntil <= now ||
      ![c.request,c.holder,c.mailboxVersion,c.limits.destination,c.limits.holder,c.limits.source].every(opaque) ||
      !/^[a-z][a-z0-9-]{1,62}$/.test(c.estate) || !/^0x[0-9a-f]{40}$/.test(c.audience)) return false;
  const origin = new URL(c.origin);
  return origin.protocol === 'https:' && origin.origin === c.origin;
}

export function federationEmail<Proof>(ports: ServicePorts<Proof>) {
  if (!/^0x[0-9a-f]{40}$/.test(ports.issuer)) throw new Error('A federation issuer account is required');
  const now = ports.now ?? Date.now;
  const issuer = ports.issuer;
  const trace = (stage: string) => { try { ports.trace?.(stage); } catch { /* diagnostics never change an outcome */ } };
  const word = (e: unknown) => e instanceof Error && /^[a-z_]{1,40}$/.test(e.message) ? e.message : 'error';
  async function authenticated(proof: Proof, operation: Operation, challenge?: string) {
    const resolved = await ports.authorize(proof, {operation, challenge, issuer, purpose});
    if (!resolved) return null;
    const c = structuredClone(resolved);
    if (!validConnection(c, now())) return null;
    const binding = await digest([purpose,issuer,c.request,c.holder,c.mailboxVersion,c.estate,c.origin,c.audience,String(c.validUntil),...(c.subject === undefined ? [] : [c.subject])]);
    return {c, binding};
  }
  async function finish(proof: Proof, challenge: string, operation: 'confirm'|'resume', code?: string) {
    if (!opaque(challenge)) return {state:'refused'} as const;
    try {
      const bound = await authenticated(proof,operation,challenge);
      if (!bound) { trace('authorize_null'); return {state:'refused'} as const; }
      const {c,binding} = bound;
      // Invalid encodings count as a guess. Values never enter the persistent vault.
      const guess = operation === 'confirm' ? await digest([binding,challenge,
        typeof code === 'string' && /^[0-9]{8}$/.test(code) ? code : 'invalid']) : undefined;
      const at = now();
      if (!validConnection(c,at)) { trace('connection_expired'); return {state:'refused'} as const; }
      const observation = ports.challenges.consume(c.request,binding,challenge,at,guess);
      if (observation === null) { trace('consume_'+ports.challenges.refusal); return {state:'refused'} as const; }
      trace('code_accepted');
      try {
        const result = await ports.recordOnce(Object.freeze({
          operationId:challenge, purpose, issuer, request:c.request, holder:c.holder, estate:c.estate,
          origin:c.origin, audience:c.audience, mailboxVersion:c.mailboxVersion,
          verifiedAt:observation, expiresAt:Math.min(observation+ttl,c.validUntil),
        }));
        if (!opaque(result.receiptRef) || !opaque(result.offerRef)) return {state:'pending'} as const;
        trace('recorded');
        const made = result.delivered;
        const jwt = (value:unknown):value is string => typeof value === 'string' && value.length <= 48_000 && /^[\w-]+\.[\w-]+\.[\w-]+$/.test(value);
        const delivered = made && jwt(made.receipt) && jwt(made.credential) ? {receipt:made.receipt, credential:made.credential} : undefined;
        if (delivered) trace('delivered');
        return {state:'recorded',receiptRef:result.receiptRef,offerRef:result.offerRef,...(delivered ? {delivered} : {})} as const;
      } catch (e) { trace('record_failed_'+word(e)); return {state:'pending'} as const; }
    } catch (e) { trace('authorize_failed_'+word(e)); return {state:'refused'} as const; }
  }
  return {
    async send(proof: Proof) {
      const challenge = randomId();
      const response = {state:'accepted' as const,challenge};
      try {
        const bound = await authenticated(proof,'send');
        if (!bound) { trace('authorize_null'); return response; }
        const {c,binding} = bound;
        const code = verificationCode();
        const check = await digest([binding,challenge,code]);
        const at = now();
        if (!validConnection(c,at)) { trace('connection_expired'); return response; }
        if (!ports.challenges.start(c,challenge,binding,check,at,Math.min(c.validUntil,at+ttl))) {
          trace('start_'+ports.challenges.refusal);
          return response;
        }
        await ports.sendCode(c.mailboxVersion,code);
        trace('sent');
      } catch (e) { trace('send_failed_'+word(e)); /* uniform public result, including provider errors */ }
      return response;
    },
    confirm: (proof: Proof, challenge: string, code: string) => finish(proof,challenge,'confirm',code),
    resume: (proof: Proof, challenge: string) => finish(proof,challenge,'resume'),
  };
}

export { verifyEmailReceipt, type ReceiptPin, type ReceiptBinding, type EmailReceipt } from './receipt.js';
export * from './issuers.js';
export { createIssuerBinding, createEmailIssuerBinding, createNameIssuerBinding, createConnectReceiptBinding } from './binding.js';
export { createIssuerVault, emailAttemptKey, type IssuerTransaction } from './vault.js';
