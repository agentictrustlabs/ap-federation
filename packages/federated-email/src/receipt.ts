// Estate Connect consumes this receipt once against the still-approved private
// request. It is neither a sign-in assertion nor a portable credential.
import { compactVerify, importJWK, type JWK } from 'jose';

export interface ReceiptPin {
  did: string;
  kid: string;
  publicKeyJwk: JWK;
}
export interface ReceiptBinding {
  holder: string;
  audience: string;
  receiptRef: string;
  offerRef: string;
  request: string;
  estate: string;
  origin: string;
  mailboxVersion: string;
  challenge: string;
}

export function emailReceipt(pin: ReceiptPin, b: ReceiptBinding, verifiedAt: number, expiresAt: number) {
  return {
    header: { alg: 'ES256', typ: 'ap-email-connection+jwt', kid: pin.kid } as const,
    payload: {
      iss: pin.did, sub: b.holder, aud: b.audience, jti: b.receiptRef,
      purpose: 'email.connect' as const, request: b.request, estate: b.estate, origin: b.origin,
      mailboxVersion: b.mailboxVersion, challenge: b.challenge, offerRef: b.offerRef,
      iat: Math.floor(verifiedAt / 1000), exp: Math.floor(expiresAt / 1000),
    },
  };
}
export type EmailReceipt = ReturnType<typeof emailReceipt>;

function same(actual: Record<string, unknown>, expected: object) {
  return Object.keys(actual).length === Object.keys(expected).length &&
    Object.entries(expected).every(([key, value]) => Object.hasOwn(actual, key) && value === actual[key]);
}

/** Pin from independently resolved email service authority. All expected fields
 * come from the holder's own private request and authenticated service handoff. */
export async function verifyEmailReceipt(jwt: string, pin: ReceiptPin, expected: ReceiptBinding, nowMillis: number) {
  const { did, kid, publicKeyJwk: key } = structuredClone(pin);
  const binding = structuredClone(expected);
  if (typeof jwt !== 'string' || jwt.length > 8192 || !Number.isSafeInteger(nowMillis) || nowMillis < 0 ||
      !/^did:web:[a-z0-9.-]+:a:0x[0-9a-f]{40}$/.test(did) || !kid.startsWith(did + '#') ||
      !/^[a-zA-Z0-9._:-]{1,128}$/.test(kid.slice(did.length + 1)) ||
      key.kty !== 'EC' || key.crv !== 'P-256' || 'd' in key) throw Error('invalid_receipt');
  const { payload, protectedHeader } = await compactVerify(jwt, await importJWK(key, 'ES256'), { algorithms: ['ES256'] });
  const data = JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(payload));
  const issuedAt = data.iat * 1000;
  const expiresAt = data.exp * 1000;
  const template = emailReceipt({ did, kid, publicKeyJwk:key }, binding, issuedAt, expiresAt);
  if (!Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(expiresAt) || issuedAt < 0 ||
      issuedAt > nowMillis || nowMillis >= expiresAt || expiresAt - issuedAt > 300_000 ||
      !same(protectedHeader, template.header) || !same(data, template.payload)) throw Error('invalid_receipt');
  return template.payload;
}
