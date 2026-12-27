// Private service bindings for the two independent Commons observers. The
// calling estate supplies a holder proof. It never supplies the facts to sign.
import { federationEmail, validConnection, type Observation } from './index.js';
import { emailReceipt, verifyEmailReceipt } from './receipt.js';
import type { Action, Authorized, Claim, EmailIssuerConfig, EmailRequest, Entry, Hex, IssuerConfig, IssuerProfile, MemberObservation, MemberRequest, MemberVerification, NameIssuerConfig, NameRequest, Registration, Reservation } from './contracts.js';
export type * from './contracts.js';

const email = 'EmailVerified';
const naming = 'NameRegistered';
const member = 'EstateMember';
// Route opaque offer handles to the correct type before any private read.
const prefix = { [email]:'e', [naming]:'a', [member]:'b' } as const;
const memberFields = 'audience estate holder operationId origin request subject validUntil';
const pinned = {
  [email]: { purpose:'email.connect', assurance:'independent-mailbox-control',
    selectors:['mailboxVerified'], evidence:['mailbox-challenge','holder-binding'] },
  [naming]: { purpose:'name.register', assurance:'finalized-registry-ownership',
    selectors:['name','epoch'], evidence:['finalized-owner','chain-bound-holder','registration-epoch'] },
  [member]: { purpose:'estate.member', assurance:'estate-attested-membership',
    selectors:['estate','origin'], evidence:['estate-attestation','holder-binding'] },
} as const;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const opaque = /^[A-Za-z0-9_-]{22,128}$/;
const hash = (s: unknown):s is Hex => typeof s === 'string' && /^0x[0-9a-f]{64}$/.test(s) && !/^0x0+$/.test(s);
const seconds = (ms:number) => Math.floor(ms / 1000);
class Refusal extends Error {}
function requireFact(x: unknown): asserts x {
  if (!x) throw new Refusal('unavailable');
}
function account(value:string) {
  const parts = /^eip155:([1-9][0-9]*):(0x[0-9a-f]{40})$/.exec(value);
  requireFact(parts && Number.isSafeInteger(Number(parts[1])) && !/^0x0+$/.test(parts[2]!));
  return { chainId:Number(parts[1]), account:parts[2] as Hex };
}
function connection(type:Claim, request:Authorized) {
  const { subject, request:id, holder, origin, audience, estate, validUntil } = request;
  const common = { subject, request:id, holder, origin, audience, estate, validUntil };
  if (type === email) {
    requireFact('mailboxVersion' in request);
    return { ...common, mailboxVersion:request.mailboxVersion };
  }
  // A name binding is the registration and its holder. The holder stamps a new
  // validity on every proof, so it is checked when the proof is redeemed and is
  // not part of the reservation's identity: a later proof (the offer, or a retry
  // after a failed sealing) is the same request. A membership is the same.
  const { validUntil:_perProof, ...stable } = common;
  requireFact('operationId' in request);
  if (type === member) {
    requireFact(!('quoteDigest' in request));
    return { ...stable, operationId:request.operationId };
  }
  requireFact(type === naming && 'quoteDigest' in request);
  return { ...stable, operationId:request.operationId, quoteDigest:request.quoteDigest, name:request.name };
}

/** Spec 465 §4. One membership per subject and estate. Anyone who knows the
 * three values can recompute the id, and every layer does. */
export function memberOperation(digest:(value:object)=>Hex, scope:{subject:string; estate:string; origin:string}) {
  return digest({ type:'estate.member.v1', subject:scope.subject, estate:scope.estate, origin:scope.origin });
}

export function issuerQuery(type:Claim,profile:IssuerProfile,audience:string,now:number) {
  const scope = pinned[type];
  return {
    subject:profile.account, role:'issuer' as const, rootDigest:profile.rootDigest, frameworkDigest:profile.frameworkDigest,
    ...profile.pins, now, assurance:scope.assurance, purpose:scope.purpose, audience,
    selectors:[...scope.selectors], maxRetentionSeconds:0 as const, onwardSharing:false as const,
  };
}

/** Spec 464 §3. Both ids are functions of public chain facts. Anyone can
 * recompute them, and the issuer does before it stores or reads a pointer. */
export function nameEnrolment(digest:(value:object)=>Hex, reg:Registration) {
  requireFact(reg.origin);
  const operationId = digest({ type:'name.enrolment.v1',
    commons:{chainId:reg.chainId, registry:reg.registry, transactionHash:reg.transactionHash, logIndex:reg.logIndex},
    origin:{chainId:reg.origin.originChainId, transactionHash:reg.origin.originTx, paidLogIndex:reg.origin.paidLogIndex} });
  const quoteDigest = digest({ type:'name.enrolment.quote.v1', name:reg.name, owner:reg.owner,
    epoch:reg.epoch.toString(), message:reg.origin.message });
  return { operationId, quoteDigest };
}

export function createFederatedIssuers<Proof>(cfg:IssuerConfig<Proof> | EmailIssuerConfig<Proof> | NameIssuerConfig<Proof>) {
  const { core, custody, challenges, vaults } = cfg;
  const profiles = structuredClone(cfg.profiles);
  const pin = cfg.emailReceipt && structuredClone(cfg.emailReceipt);
  const digest = core.credentialDigestOf;
  const now = cfg.now ?? Date.now;
  const trace = (stage:string) => { try { cfg.trace?.(stage); } catch { /* diagnostics never change an outcome */ } };
  const addresses = { [email]:profiles[email] && account(profiles[email].account).account,
    [naming]:profiles[naming] && account(profiles[naming].account).account,
    [member]:profiles[member] && account(profiles[member].account).account };
  requireFact((profiles[email] || profiles[naming]) && addresses[email] !== addresses[naming]);
  // The member type belongs to the naming issuer. It shares that issuer's
  // account, DID, key and status lists and nothing of its definition or grant.
  if (profiles[member] || vaults[member]) {
    const m = profiles[member], n = profiles[naming];
    requireFact(m && n && vaults[member] && vaults[naming] && m.account === n.account && m.did === n.did && m.keyId === n.keyId &&
      digest(m.publicKeyJwk) === digest(n.publicKeyJwk) && m.revocationList === n.revocationList &&
      m.suspensionList === n.suspensionList && m.tokenList === n.tokenList && m.frameworkDigest === n.frameworkDigest &&
      m.typeId !== n.typeId && m.pins.definitionDigest !== n.pins.definitionDigest &&
      m.pins.policyDigest !== n.pins.policyDigest && m.rootDigest !== n.rootDigest);
  }
  // A station with an email profile has the whole mailbox authority or none of it.
  const sends = typeof cfg.sendCode === 'function', signsConnection = typeof custody.signConnection === 'function';
  if (profiles[email]) requireFact(pin && challenges && sends && signsConnection && profiles[email].did === pin.did &&
    pin.kid !== pin.did + '#' + profiles[email].keyId && !('d' in pin.publicKeyJwk) &&
    (pin.publicKeyJwk.x !== profiles[email].publicKeyJwk.x || pin.publicKeyJwk.y !== profiles[email].publicKeyJwk.y));
  else requireFact(!pin && !challenges && !sends && !signsConnection && !vaults[email]);
  for (const type of [email,naming,member] as const) {
    const profile = profiles[type];
    if (!profile && !vaults[type]) continue;
    requireFact(profile && vaults[type]);
    const did = core.parseIssuerDidWeb(profile.did);
    requireFact(did && did.address === addresses[type] && !('d' in profile.publicKeyJwk) &&
      Number.isSafeInteger(profile.lifetimeSeconds) && profile.lifetimeSeconds > 0 &&
      profile.revocationList !== profile.suspensionList && [profile.revocationList,profile.suspensionList].every(url => {
        const list = new URL(url);
        return list.origin === 'https://' + did.host && !list.username && !list.password && !list.hash && !list.search && list.href === url;
      }));
  }

  async function authorize(proof:Proof, type:Claim, op:Action['operation'], reference?:string, beside?:(request:Authorized)=>void) {
    const selected = profiles[type], issuer = addresses[type], vault = vaults[type];
    requireFact(selected && issuer && vault);
    const profile = selected;
    const action:Action = {operation:op, purpose:pinned[type].purpose, issuer};
    if (op === 'confirm' || op === 'resume') action.challenge = reference;
    else if (reference !== undefined) action.reference = reference;
    const request = structuredClone(await cfg.authorize(proof, {...action}));
    trace(request ? 'proof_redeemed' : 'proof_refused');
    requireFact(request && Number.isSafeInteger(now()) && now() >= 0 && Number.isSafeInteger(request.validUntil) && request.validUntil > now() &&
      opaque.test(request.request) && opaque.test(request.holder) && /^[a-z][a-z0-9-]{1,62}$/.test(request.estate) &&
      /^0x[0-9a-f]{40}$/.test(request.audience) && !/^0x0+$/.test(request.audience) &&
      new URL(request.origin).protocol === 'https:' && new URL(request.origin).origin === request.origin);
    account(request.subject);
    if (type === email) requireFact('mailboxVersion' in request && !('operationId' in request) && validConnection(request, now()));
    else if (type === naming) requireFact(!('mailboxVersion' in request) && 'quoteDigest' in request && hash(request.operationId) && hash(request.quoteDigest) &&
      /^[a-z0-9][a-z0-9-]{0,62}\.me$/.test(request.name) && (op !== 'registered' || request.operationId === reference));
    // A membership request has exactly these fields. Its id is recomputed here
    // and is never taken from the proof, the estate or the caller.
    else requireFact(type === member && (op === 'member' || op === 'offer') && !('mailboxVersion' in request) &&
      !('quoteDigest' in request) && Object.keys(request).sort().join(' ') === memberFields && hash(request.operationId) &&
      request.request === request.operationId && request.holder !== request.request &&
      request.operationId === memberOperation(digest, request));
    const requestDigest = digest(connection(type, request));
    const key = digest({ issuer:profile.account, type, operation:'operationId' in request ? request.operationId : request.request });

    async function standing() {
      // These independent reads start only after the proof has been redeemed.
      // Neither result is reusable. Recheck both deadlines after the slower read.
      const read = async () => {
        const at = seconds(now());
        const [grant,current] = await Promise.all([
          core.resolveProtectedRole(type, issuerQuery(type,profile,request!.audience,at)),
          cfg.current(structuredClone(request!), {...action}, structuredClone(profile)),
        ]);
        return {at,grant,current};
      };
      // The trust read is indeterminate when the chain head moves under it.
      // Repeat the same complete read once. Nothing from the first is kept.
      let checked = await read();
      if (checked.grant.decision === 'indeterminate') { trace('standing_repeat'); checked = await read(); }
      const {at,grant,current} = checked;
      trace('standing_grant_'+(grant.decision === 'match' ? 'match' : grant.decision === 'indeterminate' ? 'indeterminate' : 'deny')+
        '_holder_'+(current === true ? 'current' : 'refused')+
        (grant.decision === 'match' && !(seconds(now()) < grant.freshUntil) ? '_stale' : ''));
      if (grant.decision === 'indeterminate') throw Error('standing_unavailable');
      requireFact(grant.decision === 'match' && hash(grant.leafDigest) && grant.checkedAt === at &&
        Number.isSafeInteger(grant.freshUntil) && grant.path.length >= 2 &&
        grant.path.at(-1)?.subject === profile.account && grant.path.at(-1)?.role === 'issuer' &&
        current === true &&
        seconds(now()) < grant.freshUntil && now() < request!.validUntil);
      return grant;
    }

    beside?.(request); // the proof is redeemed: what else must be known may be asked while the standing is
    const grant = await standing();
    return { request, type, profile, issuer, vault, key, requestDigest, grant, standing };
  }
  type Session = Awaited<ReturnType<typeof authorize>>;

  async function ownership(request:NameRequest) {
    requireFact(cfg.settled && core.verifyNameRegistration);
    const payment = structuredClone(await cfg.settled(request.operationId));
    if (!payment) throw Error('pending_settlement');
    const reg = payment.registration;
    // An enrolled registration commits to its own coordinates (spec 464 §3).
    if (reg.origin) {
      const ids = nameEnrolment(digest, reg);
      requireFact(ids.operationId === request.operationId && ids.quoteDigest === request.quoteDigest);
    }
    requireFact(payment.subject === request.subject && payment.operationId === request.operationId &&
      payment.quoteDigest === request.quoteDigest && reg.name === request.name &&
      reg.epoch >= 0n && reg.epoch <= BigInt(Number.MAX_SAFE_INTEGER));
    const result = await core.verifyNameRegistration(reg, account(request.subject), seconds(now()));
    requireFact(result.ok && result.owner === reg.owner && result.epoch === reg.epoch && hash(result.binding));
    const observation = {
      operationId:payment.operationId, quoteDigest:payment.quoteDigest, name:reg.name, registry:reg.registry,
      chainId:reg.chainId, owner:reg.owner, epoch:Number(reg.epoch), blockNumber:reg.blockNumber.toString(),
      blockHash:reg.blockHash, transactionHash:reg.transactionHash, logIndex:reg.logIndex, node:result.node,
      ...(reg.origin ? {binding:'origin-act-v1', origin:{chainId:reg.origin.originChainId, credits:reg.origin.credits,
        bridge:reg.origin.bridge, transactionHash:reg.origin.originTx, blockNumber:reg.origin.originBlockNumber.toString(),
        blockHash:reg.origin.originBlockHash, paidLogIndex:reg.origin.paidLogIndex, message:reg.origin.message}} : {}),
    };
    return { observation, verification:{binding:result.binding, finalizedBlockHash:result.finalizedBlockHash,
      finalizedBlockNumber:result.finalizedBlockNumber.toString()} };
  }

  // The whole evidence of a membership. Nothing of one proof is in it: no
  // nonce, validity, key or block. A later proof observes the same thing.
  function attestation(request:MemberRequest) {
    const { subject, estate, origin, audience, operationId } = request;
    requireFact(operationId === memberOperation(digest, request));
    const observation:MemberObservation = { binding:'estate-attestation-v1', operationId, subject, estate, origin, audience };
    const verification:MemberVerification = { binding:'estate-attestation-v1' };
    return { observation, verification };
  }

  // The registration and the standing are separate questions. Ring 0 spec 466
  // L30: they are asked together and judged in the order they always were. Both
  // are still asked anew at every stage, and one refusal still ends the stage.
  async function live(session:Session, r:Reservation) {
    const standing = session.standing();
    standing.catch(() => undefined); // judged below, or already refused by the first
    if (session.type === naming) {
      const current = await ownership(session.request as NameRequest);
      requireFact(digest(current.observation) === r.evidenceDigest);
    } else if (session.type === member) {
      // The estate attested again with the proof this call redeemed.
      requireFact(digest(attestation(session.request as MemberRequest).observation) === r.evidenceDigest);
    } else requireFact(session.type === email);
    const fresh = await standing;
    requireFact(fresh.leafDigest === r.grant.leafDigest && seconds(now()) < fresh.freshUntil && now() < session.request.validUntil);
  }

  function matches(session:Session, entry:Entry) {
    const r = entry.reservation;
    requireFact(r.type === session.type && r.issuer === session.profile.account && r.requestDigest === session.requestDigest &&
      r.profileDigest === digest(session.profile) && hash(r.evidenceDigest) && Number.isSafeInteger(r.observedAt) &&
      r.observedAt <= now() && uuid.test(r.offerRef) && r.offerRef[0] === prefix[session.type] &&
      (session.type !== email || (r.receiptRef && uuid.test(r.receiptRef))) &&
      Number.isSafeInteger(r.slots.bitstring) && r.slots.bitstring >= 0 &&
      Number.isSafeInteger(r.slots.token) && r.slots.token >= 0);
    return r;
  }

  function binding(request:EmailRequest, r:Reservation) {
    return {holder:request.holder, audience:request.audience, request:request.request, estate:request.estate,
      origin:request.origin, mailboxVersion:request.mailboxVersion, challenge:r.operationId, offerRef:r.offerRef,
      receiptRef:r.receiptRef!};
  }

  async function documentFor(session:Session, r:Reservation) {
    const { profile, type, request } = session;
    const scope = pinned[type];
    const start = seconds(r.observedAt);
    const expires = start + profile.lifetimeSeconds;
    requireFact(seconds(now()) < expires &&
      (await core.checkIssuanceProfile(type,profile.pins,{
        typeId:profile.typeId, issuerKind:'service', subjectKind:'person', assurance:scope.assurance,
        evidence:scope.evidence.map(kind => ({kind,observedAt:start})), suite:'es256-vc-jose',
        statusMethod:'BitstringStatusListEntry', issuedAt:start, expiresAt:expires,
      })).decision === 'match');
    return {
      '@context':['https://www.w3.org/ns/credentials/v2', profile.context],
      id:'urn:uuid:' + r.offerRef, type:['VerifiableCredential',profile.typeId], issuer:profile.did,
      holder:request.subject, validFrom:new Date(start*1000).toISOString(), validUntil:new Date(expires*1000).toISOString(),
      credentialSubject:type === email ? {mailboxVerified:true} :
        type === member ? {id:r.observation.subject,estate:r.observation.estate,origin:r.observation.origin} :
        {name:r.observation.name,epoch:r.observation.epoch},
      credentialProfile:profile.pins, credentialStatus:core.bitstringStatusEntries({
        index:r.slots.bitstring, revocationList:profile.revocationList, suspensionList:profile.suspensionList,
      }),
    };
  }

  // A mailbox code is evidence of one moment and is sealed within five minutes
  // of it. A name's evidence is chain state, proved again by `live` at every
  // stage, so an unsealed name reservation is resumed at any later time by a
  // new proof from the same holder (spec 464 §6.4). A membership is attested
  // again by the estate with every proof, so it resumes the same way.
  const fresh = (type:Claim, r:Reservation) => type === email ? now() - r.observedAt < 300_000 : r.observedAt <= now();

  async function seal(session:Session, r:Reservation) {
    const { profile, request, type } = session;
    requireFact(fresh(type,r));
    trace('seal_profile');
    const document = await documentFor(session,r);
    const credentialDigest = digest(document);
    await live(session,r);
    trace('seal_sign');
    // Spec 463 §3.4. The credential and the connection receipt are two
    // documents fixed by the same reservation and signed under separate
    // evidence. Neither depends on the other, so they are signed together.
    const signReceipt = async () => {
      if (!('mailboxVersion' in request)) return undefined;
      requireFact(pin && custody.signConnection);
      const expected = binding(request,r);
      const unsigned = emailReceipt(pin,expected,r.observedAt,Math.min(r.observedAt+300_000,request.validUntil));
      const signed = await custody.signConnection(unsigned, structuredClone(r));
      const claims = await verifyEmailReceipt(signed,pin,expected,now());
      requireFact(claims.iat === seconds(r.observedAt) && claims.exp === seconds(Math.min(r.observedAt+300_000, request.validUntil)));
      return signed;
    };
    const [credential,receipt] = await Promise.all([core.issueVcJwt(document,{
      facet:{subjectAgent:session.issuer, keyId:profile.keyId, suite:'es256-vc-jose',
        publicKeyJwk:profile.publicKeyJwk, credentialTypes:[profile.typeId]},
      async evidence(claims) {
        requireFact(claims.credential_digest === credentialDigest && claims.issuer_key_id === profile.keyId &&
          claims.credential_type === profile.typeId && claims.suite === 'es256-vc-jose');
        return custody.issuanceEvidence(structuredClone(r),claims);
      },
      signer:{alg:'ES256', async sign(message,context) {
        requireFact(context?.evidenceToken && context.audience);
        return custody.signCredential(profile.account, profile.keyId, message, context);
      }},
    }),signReceipt()]);
    trace('seal_signed');
    const issuance = {type:'ap.issuance.v1', digest:credentialDigest, issuerKeyId:profile.keyId,
      credentialType:profile.typeId, issuedTo:account(request.subject).account, subject:request.subject,
      issuedAt:document.validFrom, ...profile.pins, observationDigest:r.evidenceDigest,
      reservationDigest:digest(r), grant:r.grant};
    const history = await core.createCredentialStatusHistory({issuer:profile.account, credentialDigest,
      issuanceDigest:digest(issuance), policyDigest:profile.pins.policyDigest, issuedAt:seconds(r.observedAt),
      slots:[{list:'jose',index:r.slots.bitstring},{list:profile.tokenList,index:r.slots.token}]});
    await live(session,r);
    requireFact(fresh(type,r));
    trace('seal_enroll');
    return session.vault.enroll(session.key,digest(r),{credential,digest:credentialDigest,issuance,history,...(receipt ? {receipt} : {})});
  }

  async function record(session:Session, observation:Record<string,unknown>, observedAt:number,
                        operationId:string, verification?:Record<string,unknown>) {
    const { type, requestDigest, profile, grant, key } = session;
    const evidenceDigest = digest(observation);
    const offerRef = prefix[type] + crypto.randomUUID().slice(1);
    trace('reserve');
    const entry = await session.vault.reserve(key,{
      type, issuer:profile.account, requestDigest, operationId, grant, observedAt, offerRef,
      ...(type === email ? {receiptRef:crypto.randomUUID()} : {}),
      profileDigest:digest(profile), evidenceDigest, observation:verification ? {...observation,verification} : observation,
    });
    trace(entry.reservation.operationId === operationId ? (entry.sealed ? 'reserved_sealed' : 'reserved') : 'reserved_earlier_attempt');
    const r = matches(session,entry);
    requireFact(r.operationId === operationId && r.evidenceDigest === evidenceDigest);
    const completed = entry.sealed ? entry : await seal(session,r);
    requireFact(digest(matches(session,completed)) === digest(r) && completed.sealed?.digest === digest(await documentFor(session,r)));
    return {r, sealed:completed.sealed};
  }

  function mailbox() {
    // Each invocation owns its session. Concurrent callers cannot swap the
    // authorized subject between consuming a challenge and recording the fact.
    let session:Session;
    const issuer = addresses[email], sendCode = cfg.sendCode;
    requireFact(pin && challenges && sendCode && issuer);
    return federationEmail<Proof>({
      now, challenges, issuer, trace,
      async authorize(proof,action) {
        session = await authorize(proof,email,action.operation,action.challenge);
        return session.request as EmailRequest;
      },
      async sendCode(version,code) {
        requireFact('mailboxVersion' in session.request && version === session.request.mailboxVersion);
        await session.standing();
        return sendCode(version,code,structuredClone(session.request));
      },
      async recordOnce(value:Readonly<Observation>) {
        const {r,sealed} = await record(session,{...value},value.verifiedAt,value.operationId);
        const refs = {receiptRef:r.receiptRef!, offerRef:r.offerRef};
        // Spec 463 §3.3. Confirm delivers to the holder whose proof this request
        // redeemed. The same gate as a later offer read applies: the issuer's
        // ledger and the live lists say valid, and the receipt verifies. When
        // the gate does not pass the references stand and nothing is delivered.
        try {
          requireFact(sealed?.receipt && 'mailboxVersion' in session.request &&
            await session.vault.status(sealed.digest) === 'valid');
          await verifyEmailReceipt(sealed.receipt,pin,binding(session.request,r),now());
          await live(session,r);
          return {...refs, delivered:{receipt:sealed.receipt, credential:sealed.credential}};
        } catch { trace('not_delivered'); return refs; }
      },
    });
  }
  async function read(proof:Proof, type:Claim, op:'receipt'|'offer', ref:string) {
    requireFact(typeof ref === 'string' && uuid.test(ref));
    const session = await authorize(proof,type,op,ref);
    const entry = await session.vault.read(session.key);
    requireFact(entry?.sealed);
    const r = matches(session,entry);
    requireFact((op === 'receipt' ? r.receiptRef : r.offerRef) === ref &&
      entry.sealed.digest === digest(await documentFor(session,r)));
    if (op === 'offer') requireFact(await session.vault.status(entry.sealed.digest) === 'valid');
    await live(session,r);
    return { request:session.request, r, sealed:entry.sealed };
  }
  return {
    send:(proof:Proof) => mailbox().send(proof),
    confirm:(proof:Proof,challenge:string,code:string) => mailbox().confirm(proof,challenge,code),
    resume:(proof:Proof,challenge:string) => mailbox().resume(proof,challenge),
    async registered(proof:Proof, operationId:string) {
      try {
        requireFact(hash(operationId));
        // Ring 0 spec 466 L53. The registration and the standing are separate questions (L30), asked together once the
        // proof is redeemed and judged in the order they always were: without standing the registration is not used.
        let owned:ReturnType<typeof ownership> | undefined;
        const session = await authorize(proof,naming,'registered',operationId,request => {
          owned = ownership(request as NameRequest);
          owned.catch(() => undefined); // judged below, after the standing
        });
        requireFact(owned);
        const { observation, verification } = await owned;
        const {r,sealed} = await record(session,observation,now(),operationId,verification);
        const recorded = {state:'recorded',offerRef:r.offerRef} as const;
        // As a confirmed mailbox is (spec 463 §3.3): the credential goes to the holder whose proof this request redeemed,
        // behind the same gate as a later offer read. The ledger says valid, and the registration, the grant and the
        // holder are read again. When the gate does not pass the reference stands and nothing is delivered.
        try {
          requireFact(sealed);
          const [status] = await Promise.all([session.vault.status(sealed.digest),live(session,r)]);
          requireFact(status === 'valid');
          return {...recorded, delivered:{credential:sealed.credential}};
        } catch { trace('not_delivered'); return recorded; }
      } catch (e) { return e instanceof Refusal ? {state:'refused'} as const : {state:'pending'} as const; }
    },
    /** Spec 465 §4. The proof is the estate's attestation. No caller names the operation. */
    async member(proof:Proof) {
      try {
        const session = await authorize(proof,member,'member');
        const request = session.request as MemberRequest;
        const { observation, verification } = attestation(request);
        const {r} = await record(session,{...observation},now(),request.operationId,{...verification});
        return {state:'recorded',offerRef:r.offerRef} as const;
      } catch (e) { return e instanceof Refusal ? {state:'refused'} as const : {state:'pending'} as const; }
    },
    async receipt(proof:Proof,receiptRef:string) {
      try {
        const {request,r,sealed} = await read(proof,email,'receipt',receiptRef);
        requireFact(pin && sealed.receipt && 'mailboxVersion' in request);
        await verifyEmailReceipt(sealed.receipt,pin,binding(request,r),now());
        return sealed.receipt;
      } catch { throw Error('unavailable'); }
    },
    async offer(proof:Proof,offerRef:string) {
      try {
        // An unknown prefix is no type. Never a default.
        const type = ([email,naming,member] as const).find(t => typeof offerRef === 'string' && offerRef[0] === prefix[t]);
        requireFact(type);
        const {sealed} = await read(proof,type,'offer',offerRef);
        return { type, format:'vc+jwt', credential:sealed.credential } as const;
      } catch { throw Error('unavailable'); }
    },
  };
}
