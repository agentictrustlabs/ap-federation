// The request between agents: the A2A extension "OID4VP In-Task Authorization" v1 (draft). The object is the extension's.
// Its flow is a server asking the client whose task it holds. When a verifier's agent calls the person's agent FIRST, the
// same object travels in the message it sends: that direction is ours (spec 467 §2).
import { didWebHost } from './request.js';

export const OID4VP_EXTENSION_URI = 'https://github.com/a2aproject/experimental-ext-oid4vp-auth/tree/main/v1';
export interface AuthorizationRequestRef { client_id: string; request_uri: string }

export const oid4vpCardExtension = () => ({ uri: OID4VP_EXTENSION_URI, required: false,
  description: 'Asks for and presents verifiable credentials with OpenID for Verifiable Presentations.', params: { oid4vpVersions: ['1.0'] } });
export const authorizationRequestMetadata = (ref: AuthorizationRequestRef) => ({ [OID4VP_EXTENSION_URI]: { authorizationRequest: ref } });

/** Null: the message carries none. `{ refused }`: it carries one this agent will not follow. The address must be the
 *  named verifier's own, so a message cannot send the person's agent to an address of the sender's choosing. */
export function authorizationRequestOf(message: { metadata?: Record<string, unknown> }): AuthorizationRequestRef | { refused: true } | null {
  const e = message.metadata?.[OID4VP_EXTENSION_URI] as { authorizationRequest?: Record<string, unknown> } | undefined;
  if (e === undefined) return null;
  const r = e?.authorizationRequest;
  if (!r || typeof r !== 'object' || Object.keys(r).sort().join(' ') !== 'client_id request_uri' || typeof r.client_id !== 'string' || typeof r.request_uri !== 'string') return { refused: true };
  const host = r.client_id.startsWith('decentralized_identifier:') ? didWebHost(r.client_id.slice(25)) : null;
  try { const u = new URL(r.request_uri); if (!host || u.origin !== `https://${host}` || u.username || u.hash) return { refused: true }; } catch { return { refused: true }; }
  return { client_id: r.client_id, request_uri: r.request_uri };
}
