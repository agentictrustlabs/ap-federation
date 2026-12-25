// Spec 465 §4. The naming station's second credential type. The issuer, its
// DID, its two keys and its status lists are the naming station's own. The
// claim, its subject, its evidence, its policy and its public names are these.
// This is a separate file because nothing of the email station imports it.
import {nameStation,type Station} from './stations.js';

export interface MemberStation extends Omit<Station,'type'> {
  type:'EstateMember';
  /** Path of this type's own JSON-LD terms. The other types share one. */
  terms:string;
}
/** Thirty days. Renewed when the member connects (spec 465 §4). */
export const memberLifetimeSeconds=30*86400;

// The estate signs its attestation again for every proof and each stage of an
// issuance redeems a fresh one, so the recorded observation does not go stale
// inside the credential's own lifetime: an unfinished issuance resumes, and a
// sealed credential is read, at any time in it.
export const memberStation:MemberStation=Object.freeze({
  type:'EstateMember',purpose:'estate.member',assurance:'estate-attested-membership',
  selectors:['estate','origin'],
  subject:{
    id:{type:'string',pattern:'^eip155:[1-9][0-9]*:0x[0-9a-f]{40}$'},
    estate:{type:'string',pattern:'^[a-z][a-z0-9-]{1,62}$'},
    origin:{type:'string',pattern:'^https://[a-z0-9.-]+$'},
  },
  requiredEvidence:['estate-attestation','holder-binding'],
  maxEvidenceAgeSeconds:memberLifetimeSeconds,maxLifetimeSeconds:memberLifetimeSeconds,
  requests:['peer-verification'],
  facetKeys:nameStation.facetKeys,
  descriptor:'ap.member.resources.v1',wellKnown:'/.well-known/ap-member-resources.json',
  // The same standing authority answers for both types of this issuer.
  statusQuery:nameStation.statusQuery,
  terms:'/credentials/EstateMember/terms/v1',
});

/** The credential types one key facet of a station may list: its own type, or
 * for the naming issuer its own type together with the member type. A set. */
export function facetTypeSets(station:Station|MemberStation,definition:(s:Station|MemberStation)=>string):string[][] {
  if(station.type==='EmailVerified')return [[definition(station)]];
  const both=[definition(nameStation),definition(memberStation)];
  return station.type==='NameRegistered'?[[definition(nameStation)],both]:[both];
}
export const sameTypes=(listed:unknown,allowed:string[][])=>Array.isArray(listed)&&new Set(listed).size===listed.length&&
  allowed.some(set=>set.length===listed.length&&set.every(type=>listed.includes(type)));
