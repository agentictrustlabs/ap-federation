// What differs between the issuer stations: the claim, its subject, the
// evidence its policy asks for and its public names. Everything else in the
// trust reader and the resource host is the same code for both.
export interface Station {
  type:'EmailVerified'|'NameRegistered';
  purpose:string;
  assurance:string;
  selectors:readonly string[];
  /** JSON Schema properties of `credentialSubject`. Every one is required. */
  subject:Record<string,object>;
  requiredEvidence:readonly string[];
  maxEvidenceAgeSeconds:number;
  maxLifetimeSeconds:number;
  /** Purposes a verifier may ask this credential for. */
  requests:readonly string[];
  facetKeys:{'es256-vc-jose':string;'es256-sd-jwt':string};
  /** Public descriptor type, its well-known path and the grant status query type. */
  descriptor:string;
  wellKnown:string;
  statusQuery:string;
}

export const emailStation:Station=Object.freeze({
  type:'EmailVerified',purpose:'email.connect',assurance:'independent-mailbox-control',
  selectors:['mailboxVerified'],subject:{mailboxVerified:{const:true}},
  requiredEvidence:['mailbox-challenge','holder-binding'],maxEvidenceAgeSeconds:300,maxLifetimeSeconds:86400,
  requests:['name-sponsorship','peer-verification'],
  facetKeys:{'es256-vc-jose':'issuer-key:vc-jose:email-verified-v1','es256-sd-jwt':'issuer-key:sd-jwt:email-verified-v1'},
  descriptor:'ap.email.resources.v1',wellKnown:'/.well-known/ap-email-resources.json',
  statusQuery:'ap.email.grant-status-query.v1',
});

// Spec 464 §4. The subject is the registered name and the registration epoch
// it was observed at. A later epoch of the same name is another registration.
export const nameStation:Station=Object.freeze({
  type:'NameRegistered',purpose:'name.register',assurance:'finalized-registry-ownership',
  selectors:['name','epoch'],
  subject:{name:{type:'string',pattern:'^[a-z0-9][a-z0-9-]{0,62}\\.me$'},epoch:{type:'integer',minimum:0}},
  requiredEvidence:['finalized-owner','chain-bound-holder','registration-epoch'],
  maxEvidenceAgeSeconds:300,maxLifetimeSeconds:86400,
  requests:['peer-verification'],
  facetKeys:{'es256-vc-jose':'issuer-key:vc-jose:name-registered-v1','es256-sd-jwt':'issuer-key:sd-jwt:name-registered-v1'},
  descriptor:'ap.name.resources.v1',wellKnown:'/.well-known/ap-name-resources.json',
  statusQuery:'ap.name.grant-status-query.v1',
});
