// The key the door verifies a request proof under (Ring 0 admission alpha.23, audit T2-1).
//
// Ring 0 compares a presented `keyId` EXACTLY with how the proof's claims spell the account (RFC 7517 §4.5: a key id
// is case-sensitive). The door used to pass the acting address lower-cased, which names the account only when the
// caller happened to spell it lower-case; a checksum-cased claim is refused as "verification key is not named by the
// proof". The door now presents the acting agent's CAIP-10 id exactly as the claims spell it, and reads the address
// back out of it only to call the validator, which takes an address.
import type { AgenticRequestProofClaims } from '@agenticprimitives/admission';

const CAIP10 = /^eip155:\d+:(0x[0-9a-fA-F]{40})$/;

/** The key id to present: the acting agent's CAIP-10 id, exactly as the claims spell it. */
export const proofKeyId = (claims: Pick<AgenticRequestProofClaims, 'actingAgentId'>): string => claims.actingAgentId;

/** The account address a key id names, for the validator call; null when it is not an account id. */
export const accountAddressOfKeyId = (keyId: string): `0x${string}` | null => (CAIP10.exec(keyId)?.[1] ?? (/^0x[0-9a-fA-F]{40}$/.test(keyId) ? keyId : null)) as `0x${string}` | null;

/** The configured signature validator, or null. An unset or malformed value is "this deployment cannot verify on its own
 *  chain" (the caller is refused), never an address to guess: the top-level wrangler vars carry no validator on purpose. */
export const configuredValidator = (v: unknown): `0x${string}` | null => (typeof v === 'string' && /^0x[0-9a-fA-F]{40}$/.test(v.trim()) && !/^0x0{40}$/i.test(v.trim()) ? (v.trim() as `0x${string}`) : null);
