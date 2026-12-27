// Spec 462 §§4–6. Only the authenticated federation composition root supplies
// these capabilities. No user-configurable origins, keys, evidence or RPCs.
import type { Connection, MailboxChallenges, Operation } from './index.js';
import type { EmailReceipt, ReceiptPin } from './receipt.js';

export type Claim = 'EmailVerified' | 'NameRegistered' | 'EstateMember';
export type Hex = `0x${string}`;
export interface Request {
  subject: string; // verified person CAIP-10
  request: string;
  holder: string; // independent pairwise handle
  estate: string;
  origin: string;
  audience: string;
  validUntil: number;
}
export type EmailRequest = Request & Connection;
export interface NameRequest extends Request {
  operationId: Hex;
  quoteDigest: Hex;
  name: string;
}
/** Spec 465 §4. The estate attests that this agent is its member. The request
 * is the operation: `request === operationId`, and the id is a function of
 * the subject, the estate and its origin that every layer recomputes. */
export interface MemberRequest extends Request {
  operationId: Hex;
}
export type Authorized = EmailRequest | NameRequest | MemberRequest;
/** The evidence of a member credential. The same for every proof of one membership. */
export interface MemberObservation {
  binding: 'estate-attestation-v1';
  operationId: Hex;
  subject: string;
  estate: string;
  origin: string;
  audience: string;
}
/** What the issuer read beyond the estate's attestation. Outside the evidence
 * digest. `agent` is the chain read of the subject's account, a later wave. */
export interface MemberVerification {
  binding: 'estate-attestation-v1';
  agent?: { chainId:number; factory:Hex; custodyEpoch:number; finalizedBlockHash:Hex; finalizedBlockNumber:string };
}
export interface Action {
  operation: Operation | 'registered' | 'member' | 'receipt' | 'offer';
  purpose: 'email.connect' | 'name.register' | 'estate.member';
  issuer: string;
  challenge?: string;
  reference?: string;
}

interface Pins { definitionDigest: Hex; policyDigest: Hex }
export interface IssuerProfile {
  account: string;
  did: string;
  typeId: string;
  context: Record<string,string>;
  keyId: string;
  publicKeyJwk: Record<string, unknown>;
  pins: Pins;
  rootDigest: Hex;
  frameworkDigest: Hex;
  lifetimeSeconds: number;
  revocationList: string;
  suspensionList: string;
  tokenList: string;
}
export interface GrantQuery extends Pins {
  subject: string;
  role: 'issuer';
  now: number;
  frameworkDigest: Hex;
  rootDigest: Hex;
  purpose: string;
  audience: string;
  assurance: string;
  selectors: string[];
  maxRetentionSeconds: 0;
  onwardSharing: false;
}
export interface Grant {
  decision: 'match';
  leafDigest: Hex;
  checkedAt: number;
  freshUntil: number;
  path: readonly { subject: string; role: string }[];
}
/** Spec 464 §2. The origin Smart Agent's own payment on its chain, linked by
 * the bridge message to the Commons registration. Public chain coordinates. */
export interface OriginAct {
  originChainId: number;
  credits: Hex;
  bridge: Hex;
  originTx: Hex;
  originBlockNumber: bigint;
  originBlockHash: Hex;
  paidLogIndex: number;
  message: Hex;
}
export interface Registration {
  origin?: OriginAct;
  name: string;
  registry: Hex;
  chainId: number;
  owner: Hex;
  epoch: bigint;
  blockNumber: bigint;
  blockHash: Hex;
  transactionHash: Hex;
  logIndex: number;
}
interface IssuanceFacts {
  typeId: string;
  issuerKind: 'service';
  subjectKind: 'person';
  assurance: string;
  evidence: { kind: string; observedAt: number }[];
  suite: 'es256-vc-jose';
  statusMethod: 'BitstringStatusListEntry';
  issuedAt: number;
  expiresAt: number;
}
interface Release {
  evidenceToken: string;
  audience: string;
}
interface Evidence {
  digest: Hex;
  issuer_key_id: string;
  credential_type: string;
  suite: 'es256-vc-jose';
  credential_digest: Hex;
}
export interface CredentialOptions {
  facet: {
    subjectAgent: Hex;
    keyId: string;
    suite: 'es256-vc-jose';
    publicKeyJwk: Record<string, unknown>;
    credentialTypes: string[];
  };
  signer: { alg:'ES256'; sign(message: Uint8Array, context?: Release): Promise<Uint8Array> };
  evidence(claims: Evidence): Promise<Release>;
}

/** Inject the versioned Core exports. The reader adapters bind operator-selected
 * grants, chain readers, profiles and registrar policy before calling Core. */
export interface IssuerCore {
  parseIssuerDidWeb(did:string): { host: string; address: Hex } | null;
  credentialDigestOf(vc:object): Hex;
  bitstringStatusEntries(input:{ index:number; revocationList:string; suspensionList:string }): readonly object[];
  issueVcJwt(vc:object, opts:CredentialOptions): Promise<string>;
  checkIssuanceProfile(type:Claim, pins:Pins, facts:IssuanceFacts):
    {decision:'match'|'deny'} | Promise<{decision:'match'|'deny'}>;
  resolveProtectedRole(type:Claim, query:GrantQuery): Promise<Grant | {decision:'deny'|'indeterminate'}>;
  verifyNameRegistration(evidence:Registration, subject:{chainId:number;account:Hex}, nowSeconds:number):
    Promise<{ok:true; node:Hex; owner:Hex; epoch:bigint; binding:Hex; finalizedBlockHash:Hex; finalizedBlockNumber:bigint} | {ok:false}>;
  createCredentialStatusHistory(origin: {
    issuer:string; credentialDigest:Hex; issuanceDigest:Hex; policyDigest:Hex;
    issuedAt:number; slots:{list:string;index:number}[];
  }): object;
}

export interface Slots { bitstring: number; token: number }
export interface Reservation {
  type: Claim;
  issuer: string;
  requestDigest: Hex;
  evidenceDigest: Hex;
  observation: Record<string,unknown>;
  observedAt: number;
  operationId: string;
  offerRef: string;
  receiptRef?: string;
  slots: Slots;
  grant: Grant;
  profileDigest: Hex;
}
export interface Sealed {
  credential: string;
  receipt?: string;
  digest: Hex;
  issuance: Record<string,unknown>;
  history: object;
}
export interface Entry { reservation: Reservation; sealed?: Sealed }
export interface IssuerVault {
  /** Scope the encrypted vault to this issuer. The key is private and stable
   * over retries. A missing or deleted completed entry must fail closed. */
  read(key:Hex): Promise<Entry | null>;
  /** Atomically allocate two unique random slots and retain the observation
   * and both references, or return the existing entry for this key. */
  reserve(key:Hex, proposed:Omit<Reservation,'slots'>): Promise<Entry>;
  /** Conditional, atomic enrollment of credential.issued:<digest>, the initial
   * credential.status:<digest> and sealed handoff. Return the stored winner. */
  enroll(key:Hex, reservationDigest:Hex, sealed:Sealed): Promise<Entry>;
  /** Read the authenticated latest status. Only published valid entries pass. */
  status(digest:Hex): Promise<'valid'|'suspended'|'revoked'|'unknown'>;
}

export interface IssuerConfig<Proof> {
  now?: () => number;
  /** Private, low-cardinality stage names for the operator. Never a code, address, proof or reference. */
  trace?(stage:string): void;
  challenges: MailboxChallenges;
  core: IssuerCore;
  emailReceipt: ReceiptPin;
  profiles: Record<'EmailVerified'|'NameRegistered',IssuerProfile> & { EstateMember?:IssuerProfile };
  vaults: Record<'EmailVerified'|'NameRegistered',IssuerVault> & { EstateMember?:IssuerVault };
  /** Authenticate the session and fresh proof for THIS operation, check
   * consent and load the request and abuse buckets from the private vault. */
  authorize(proof:Proof, action:Action): Promise<Authorized | null>;
  /** Recheck consent, current request, delegated service wire and live facet.
   * Independent of proof consumption. Must compare the full request. */
  current(request:Authorized, action:Action, profile:IssuerProfile): Promise<boolean>;
  sendCode(mailboxVersion:string, code:string, request:EmailRequest): Promise<void>;
  /** Read a settled sponsorship/purchase from the authoritative private ledger.
   * The operation must commit to the exact registrar transaction and event. */
  settled(operationId:Hex): Promise<{
    operationId:Hex; quoteDigest:Hex; subject:string; registration:Registration;
  } | null>;
  custody: {
    signConnection(receipt:EmailReceipt, reservation:Reservation): Promise<string>;
    issuanceEvidence(reservation:Reservation, claims:Evidence): Promise<Release>;
    signCredential(issuer:string, keyId:string, message:Uint8Array, context:Release): Promise<Uint8Array>;
  };
}

/** An email-only station has no registrar, naming vault or naming signing authority. */
export interface EmailIssuerConfig<Proof> extends Omit<IssuerConfig<Proof>,'profiles'|'vaults'|'settled'|'core'> {
  profiles: { EmailVerified:IssuerProfile; NameRegistered?:never; EstateMember?:never };
  vaults: { EmailVerified:IssuerVault; NameRegistered?:never; EstateMember?:never };
  settled?:never;
  core:Omit<IssuerCore,'verifyNameRegistration'> & {verifyNameRegistration?:never};
}

/** Spec 464 §4. A naming-only station has no mailbox, code, receipt pin or email signing authority.
 * Spec 465 §4. The member credential is a second type of the same issuer: it has
 * the naming issuer's account, DID, key and status lists, and its own definition. */
export interface NameIssuerConfig<Proof> extends Omit<IssuerConfig<Proof>,'profiles'|'vaults'|'challenges'|'emailReceipt'|'sendCode'|'custody'> {
  profiles: { NameRegistered:IssuerProfile; EstateMember?:IssuerProfile; EmailVerified?:never };
  vaults: { NameRegistered:IssuerVault; EstateMember?:IssuerVault; EmailVerified?:never };
  challenges?:never;
  emailReceipt?:never;
  sendCode?:never;
  custody: Omit<IssuerConfig<Proof>['custody'],'signConnection'> & {signConnection?:never};
}
