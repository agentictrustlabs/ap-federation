// This issuer's only durable record host. External methods expose an issuer
// operation, an active broker reservation, or a status projection, never SQL.
import {compactVerify} from 'jose';
import {credentialDigestOf as digest,bitstringStatusEntries} from '@agenticprimitives/verifiable-credentials';
import {emailAttemptKey,memberOperation,nameEnrolment,verifyEmailReceipt,type Hex,type TemporarySql,type Observation,type Reservation,type IssuerProfile,
  type ReceiptPin,type Registration,type Sealed} from '@ap-federation/federated-email';
import {createCodec,type Envelopes,type Wrapper} from './issuer-envelopes.js';
import {issuerLedger,ensure,type StatusCore,type Head,type Opened} from './issuer-ledger.js';
import type {Verified} from './challenge-release.js';
import {emailVaultOperator} from './vault.js';
import {nameVaultOperator} from './name-vault.js';
import type {NameConfirmation} from './name-release.js';
import type {NameServices} from './name-worker.js';
import {emailStation,nameStation} from './stations.js';
import {memberStation} from './member-station.js';
import {memberRequestDigest} from './member-authority.js';
import type {Services} from './worker.js';
import {statusCommand,type ChangeApprover,type ChangeReply} from './status-change.js';

export type VaultCore=StatusCore & Envelopes;
/** With `station:'names'` (spec 464) there is no receipt pin: the evidence is the chain. */
export interface VaultPins {profile:IssuerProfile;receipt?:ReceiptPin;station?:'names';audience:string;grantDigest:Hex;keyId:string;
  /** Spec 465 §4. Naming station only: the same issuer's second type, with its
   * own profile and its own leaf grant. It is NOT part of the ledger binding. */
  member?:{profile:IssuerProfile;grantDigest:Hex}}
/** What an existing ledger was created under. A ledger refuses any other
 * value, so this is the pins as they were before a second type existed: adding,
 * changing or removing `member` never changes it, and nothing else may be left out. */
export function ledgerBinding(pins:VaultPins):Hex {
  const {member:_second,...legacy}=pins;
  return digest(legacy);
}
/** What a change can be refused for by the ledger or by Core. Anything else is a failure, not an answer. */
const reasons=['revoked','invalid_transition','revision_conflict','binding_mismatch','invalid_command','operation_conflict','unknown_credential'];
export interface VerifiedStatusHead extends Head {freshUntilMs:number}
// The issuer allocates status slots once, even when a second Home has a different
// accreditation path. Only the two grant digests and the audience may differ.
export function nameInventory(primary:VaultPins,additional:VaultPins):Hex {
  const {member:_member,...base}=primary;
  ensure(primary.station==='names' && additional.station==='names' && additional.member===undefined &&
    additional.audience!==base.audience && hash(additional.grantDigest) && additional.grantDigest!==base.grantDigest &&
    hash(additional.profile.rootDigest) && hash(additional.profile.frameworkDigest) &&
    additional.profile.rootDigest!==base.profile.rootDigest &&
    eq(additional,{...base,audience:additional.audience,grantDigest:additional.grantDigest,
      profile:{...base.profile,rootDigest:additional.profile.rootDigest,frameworkDigest:additional.profile.frameworkDigest}}));
  return ledgerBinding(primary);
}
export interface Ports {
  /** Configured by the issuer Worker, never by an RPC caller. */
  primaryNames?:VaultPins;
  CONFIRMED:Verified|{current(ref:Parameters<Verified['current']>[0]):Promise<NameConfirmation|null>};
  /** Naming station only. The vault reads the registration itself. */
  REGISTRATIONS?:NameServices['REGISTRATIONS'];
  /** Member type only. The vault asks the proof authority itself what it
   * verified, and does not take the issuing Worker's relay for it. */
  AUTHORITY?:Pick<NameServices['AUTHORITY'],'attested'>;
  TRUST:Services['TRUST']&Partial<ChangeApprover>;
  PUBLISHED:{
    /** Publishes this exact inventory and waits for it. Only a writer calls it. */
    current(head:Head):Promise<VerifiedStatusHead|null>;
    /** The set that is live now. Never starts a publication for a reader's sake. */
    held():Promise<VerifiedStatusHead|null>;
  };
  /** Keeps work alive after the answer. Without it the work is only started. */
  background?:(work:Promise<unknown>)=>void;
  /** What this holder already opened. Absent, every read is unwrapped by custody. */
  opened?:Opened;
}
const hash=(s:unknown):s is Hex=>typeof s==='string'&&/^0x(?!0{64}$)[0-9a-f]{64}$/.test(s);
const eq=(a:object,b:object)=>digest({value:a})===digest({value:b});
const seconds=(t:number)=>Math.floor(t/1000);
function same(a:Head,b:Head){
  return a.issuer===b.issuer&&a.sequence===b.sequence&&a.count===b.count&&a.inventoryDigest===b.inventoryDigest;
}

export function createPrivateVault(input:VaultPins,db:TemporarySql,core:VaultCore,wrapper:Wrapper,ports:Ports,now=Date.now) {
  const {profile,receipt,audience,grantDigest,member}=structuredClone(input);
  const {account:issuer,keyId,tokenList,pins}=profile;
  const account=issuer.split(':')[2]!;
  ensure(/^eip155:[1-9]\d*:0x(?!0{40}$)[a-f0-9]{40}$/.test(issuer)&&
    /^0x(?!0{40}$)[a-f0-9]{40}$/.test(audience)&&profile.did.endsWith(':a:'+account)&&
    (input.station===undefined||input.station==='names')&&keyId!==tokenList&&hash(grantDigest)&&
    !('d' in profile.publicKeyJwk));
  const naming=input.station==='names';
  const station=naming?nameStation:emailStation;
  // One evidence source per station, fixed by the operator's pins.
  ensure(naming ? receipt===undefined&&typeof ports.REGISTRATIONS?.verifyNameRegistration==='function'
    : receipt&&receipt.did===profile.did&&!('d' in receipt.publicKeyJwk)&&ports.REGISTRATIONS===undefined);
  // The second type is the naming issuer's own. It shares the account, the
  // DID, the key and the lists; its definition and its grant are different.
  if(member!==undefined){
    const m=member.profile;
    ensure(naming&&Object.keys(member).sort().join(' ')==='grantDigest profile'&&hash(member.grantDigest)&&member.grantDigest!==grantDigest&&
      typeof ports.AUTHORITY?.attested==='function'&&m.account===issuer&&m.did===profile.did&&m.keyId===keyId&&
      eq(m.publicKeyJwk,profile.publicKeyJwk)&&m.tokenList===tokenList&&m.revocationList===profile.revocationList&&
      m.suspensionList===profile.suspensionList&&m.typeId!==profile.typeId&&
      m.pins.policyDigest!==pins.policyDigest&&m.pins.definitionDigest!==pins.definitionDigest&&m.rootDigest!==profile.rootDigest);
  }
  const ledger=issuerLedger(db,issuer,ports.primaryNames?nameInventory(ports.primaryNames,input):ledgerBinding(input),createCodec(issuer,core,wrapper),core,ports.opened,now);
  // Stage names, elapsed and remaining milliseconds for the operator's live tail. No request data.
  const trace=(stage:string,ms?:number)=>console.log(JSON.stringify({vault:naming?'name':'email',stage,...(ms===undefined?{}:{ms})}));
  // Each type stands under its own grant. `second` asks for the member type's.
  async function standing(second=false){
    const of=second?{station:memberStation,profile:member!.profile,grantDigest:member!.grantDigest}:{station,profile,grantDigest};
    ensure(!second||member);
    const read=async()=>{
      const at=seconds(now());
      const grant=await ports.TRUST.resolveProtectedRole(of.station.type,{
        subject:issuer,role:'issuer',rootDigest:of.profile.rootDigest,frameworkDigest:of.profile.frameworkDigest,
        ...of.profile.pins,now:at,assurance:of.station.assurance,purpose:of.station.purpose,audience,
        selectors:[...of.station.selectors],maxRetentionSeconds:0,onwardSharing:false,
      } as Parameters<Ports['TRUST']['resolveProtectedRole']>[1]);
      return {at,grant};
    };
    // The trust read is indeterminate when the chain head moves under it.
    // Repeat the same complete read once. Nothing from the first is kept.
    let checked=await read();
    if(checked.grant.decision==='indeterminate'){trace('standing_repeat');checked=await read();}
    const {at,grant}=checked;
    const shape=grant.decision==='match'&&grant.checkedAt===at&&grant.leafDigest===of.grantDigest&&
      grant.path.length===2&&grant.path[0]?.role==='accreditor'&&grant.path[1]?.subject===issuer&&
      grant.path[1]?.role==='issuer'&&Number.isSafeInteger(grant.freshUntil);
    trace('standing_'+(grant.decision==='match'?(shape?(grant.freshUntil>seconds(now())?'fresh':'stale'):'other_grant'):
      grant.decision==='indeterminate'?'indeterminate':'deny'),(seconds(now())-at)*1000);
    ensure(shape&&grant.freshUntil>seconds(now())&&at<=seconds(now()));
    return grant;
  }

  // Challenge release exists only inside a current post-consumption issuer
  // call. Rebuild the exact holder binding, without storing a bearer proof.
  // Spec 464 §2. The naming reservation carries public chain coordinates and
  // nothing private. The release names the subject and the request the
  // reservation's digest commits to. With `chain`, the vault reads the
  // registration and its origin payment itself, at blocks proved final, and
  // never takes the issuer's word for the binding.
  async function registered(key:Hex,r:Omit<Reservation,'slots'>,chain:boolean) {
    const {verification,...facts}=r.observation as Record<string,any>;
    const o=facts,act=o.origin;
    ensure(r.issuer===issuer&&r.type==='NameRegistered'&&r.profileDigest===digest(profile)&&r.receiptRef===undefined&&
      verification&&act&&o.binding==='origin-act-v1'&&hash(o.operationId)&&
      key===digest({issuer,type:r.type,operation:o.operationId})&&r.operationId===o.operationId&&
      r.evidenceDigest===digest(facts)&&r.observedAt<=now()&&
      r.grant.leafDigest===grantDigest);
    const release=await ports.CONFIRMED.current({requestDigest:r.requestDigest,evidenceDigest:r.evidenceDigest,operationId:r.operationId});
    trace(release?'holder_release':'holder_release_none',release?release.freshUntil-now():undefined);
    ensure(release&&'binding' in release&&Number.isSafeInteger(release.validUntil)&&Number.isSafeInteger(release.freshUntil));
    const {subject,validUntil,binding:b}=release as NameConfirmation;
    ensure(b&&typeof b==='object'&&typeof subject==='string');
    ensure(b.audience===audience&&now()<release.freshUntil&&
      Number.isSafeInteger(validUntil)&&validUntil>now()&&
      digest({subject,request:b.request,holder:b.holder,origin:b.origin,audience,estate:b.estate,
        operationId:o.operationId,quoteDigest:o.quoteDigest,name:o.name})===r.requestDigest);
    if(chain){
      const registration:Registration={name:o.name,registry:o.registry,chainId:o.chainId,owner:o.owner,epoch:BigInt(o.epoch),
        blockNumber:BigInt(o.blockNumber),blockHash:o.blockHash,transactionHash:o.transactionHash,logIndex:o.logIndex,
        origin:{originChainId:act.chainId,credits:act.credits,bridge:act.bridge,originTx:act.transactionHash,
          originBlockNumber:BigInt(act.blockNumber),originBlockHash:act.blockHash,paidLogIndex:act.paidLogIndex,message:act.message}};
      const ids=nameEnrolment(digest,registration);
      const parts=subject.split(':');
      ensure(ids.operationId===o.operationId&&ids.quoteDigest===o.quoteDigest&&parts.length===3&&parts[0]==='eip155'&&
        parts[1]===String(act.chainId)&&parts[2]===o.owner);
      const result=await ports.REGISTRATIONS!.verifyNameRegistration(registration,{chainId:act.chainId,account:o.owner},seconds(now()));
      trace(result.ok?'registration_final':'registration_refused');
      ensure(result.ok&&result.owner===o.owner&&result.epoch===registration.epoch&&result.node===o.node&&hash(result.binding)&&
        now()<release.freshUntil);
    }
    return release;
  }
  // Spec 465 §4. A member reservation holds the estate's attestation and
  // nothing private. Two reads answer for it and neither is the issuing
  // Worker's word: the release says that Worker's request is in flight for
  // this exact reservation, and the proof authority's own record names the
  // subject and the request it verified. Everything that is checked or
  // returned comes from the authority's record.
  async function attested(key:Hex,r:Omit<Reservation,'slots'>) {
    ensure(member&&ports.AUTHORITY);
    const {verification,...facts}=r.observation as Record<string,any>;
    const o=facts;
    ensure(r.issuer===issuer&&r.type==='EstateMember'&&r.profileDigest===digest(member.profile)&&r.receiptRef===undefined&&
      eq({verification},{verification:{binding:'estate-attestation-v1'}})&&
      Object.keys(o).sort().join(' ')==='audience binding estate operationId origin subject'&&o.binding==='estate-attestation-v1'&&
      hash(o.operationId)&&[o.subject,o.estate,o.origin].every(v=>typeof v==='string')&&
      o.operationId===memberOperation(digest,{subject:o.subject,estate:o.estate,origin:o.origin})&&o.audience===audience&&
      key===digest({issuer,type:r.type,operation:o.operationId})&&r.operationId===o.operationId&&
      r.evidenceDigest===digest(facts)&&r.observedAt<=now()&&
      r.grant.leafDigest===member.grantDigest);
    const [release,record]=await Promise.all([
      ports.CONFIRMED.current({requestDigest:r.requestDigest,evidenceDigest:r.evidenceDigest,operationId:r.operationId}),
      ports.AUTHORITY.attested({requestDigest:r.requestDigest,operationId:r.operationId}),
    ]);
    trace(release?'holder_release':'holder_release_none',release?release.freshUntil-now():undefined);
    trace(record?'member_attested':'member_attested_none',record?record.freshUntil-now():undefined);
    ensure(release&&record&&typeof record==='object'&&Number.isSafeInteger(release.freshUntil)&&
      Number.isSafeInteger(record.validUntil)&&Number.isSafeInteger(record.freshUntil));
    const {subject,validUntil,binding:b}=record;
    ensure(b&&typeof b==='object'&&Object.keys(b).sort().join(' ')==='audience estate holder origin request'&&
      subject===o.subject&&b.estate===o.estate&&b.origin===o.origin&&b.audience===audience&&b.request===o.operationId&&
      typeof b.holder==='string'&&/^[A-Za-z0-9_-]{22,128}$/.test(b.holder)&&b.holder!==b.request&&
      validUntil>now()&&now()<record.freshUntil&&now()<release.freshUntil&&
      memberRequestDigest({subject,request:b.request,holder:b.holder,origin:b.origin,audience:b.audience,estate:b.estate,
        operationId:o.operationId})===r.requestDigest);
    // The relay must agree with the record. It adds nothing to it.
    ensure('binding' in release&&release.subject===subject&&eq((release as NameConfirmation).binding,b));
    const confirmation:NameConfirmation={subject,validUntil,freshUntil:Math.min(release.freshUntil,record.freshUntil),
      binding:{request:b.request,holder:b.holder,estate:b.estate,origin:b.origin,audience:b.audience}};
    return confirmation;
  }
  async function confirmed(key:Hex,r:Omit<Reservation,'slots'>,chain=true) {
    // The type is in the stored, authenticated reservation. An unknown type is refused by the name check.
    if(naming)return r.type==='EstateMember'?attested(key,r):registered(key,r,chain);
    const o=r.observation as unknown as Observation;
    ensure(r.issuer===issuer&&r.type==='EmailVerified'&&r.profileDigest===digest(profile)&&
      o.issuer===account&&o.purpose==='email.connect'&&o.audience===audience&&
      key===digest({issuer,type:r.type,operation:o.request})&&r.operationId===o.operationId&&
      r.evidenceDigest===digest(o)&&r.observedAt===o.verifiedAt&&o.verifiedAt<=now()&&
      now()<o.expiresAt&&o.expiresAt<=o.verifiedAt+300_000&&r.grant.leafDigest===grantDigest);
    const release=await ports.CONFIRMED.current({requestDigest:r.requestDigest,evidenceDigest:r.evidenceDigest,operationId:r.operationId});
    trace(release?'holder_release':'holder_release_none',release?release.freshUntil-now():undefined);
    ensure(release&&Number.isSafeInteger(release.validUntil)&&Number.isSafeInteger(release.freshUntil));
    const {subject,validUntil}=release;
    const {request,holder,estate,origin,mailboxVersion}=o;
    ensure(digest({subject,request,holder,origin,audience,estate,validUntil,mailboxVersion})===r.requestDigest&&
      o.expiresAt===Math.min(o.verifiedAt+300_000,validUntil)&&now()<release.freshUntil);
    return release;
  }
  async function authorize(key:Hex,r:Reservation,chain=true){
    // The authenticated reservation identifies both reads. Neither result
    // alone authorizes a release. Recheck both deadlines after the slower one.
    const second=naming&&r.type==='EstateMember';
    const [grant,release]=await Promise.all([standing(second),confirmed(key,r,chain)]);
    if(!eq(r.grant.path,grant.path))trace('authorize_other_path');
    ensure(eq(r.grant.path,grant.path));
    const freshUntil=Math.min(release.freshUntil,release.validUntil,grant.freshUntil*1000,
      ...(r.type==='NameRegistered'||second?[]:[r.observedAt+300_000]),now()+30_000);
    trace(now()<freshUntil?'authorized':release.freshUntil<=now()?'authorize_holder_expired':
      grant.freshUntil*1000<=now()?'authorize_grant_expired':'authorize_expired',freshUntil-now());
    ensure(now()<freshUntil);
    // The naming reservation holds no private request. The evidence broker
    // needs the one its digest commits to, so the approval carries it.
    return {reservationDigest:digest(r),subject:release.subject,validUntil:release.validUntil,
      grantDigest:second?member!.grantDigest:grantDigest,freshUntil,
      ...('binding' in release?{binding:(release as NameConfirmation).binding}:{})};
  }

  async function snapshot(wanted?:VerifiedStatusHead) {
    const grant=await standing();
    const {meta,slots,check,verifyBatches,intact}=await ledger.open();
    verifyBatches();
    const {sequence,count,inventoryDigest}=meta.head;
    const head={issuer,sequence,count,inventoryDigest};
    ensure(count>0&&sequence>=1&&slots.length===count*2&&(!wanted||(
      same(head,wanted)&&Number.isSafeInteger(wanted.freshUntilMs)&&now()<wanted.freshUntilMs&&wanted.freshUntilMs<=now()+300_000)));
    const freshUntilMs=Math.min(grant.freshUntil*1000,now()+30_000);
    ensure(now()<freshUntilMs);
    const projected=slots.map(slot=>{
      ensure((slot.list==='jose'||slot.list===tokenList)&&slot.index>=0&&slot.index<131072);
      return {...slot,list:slot.list==='jose'?keyId:tokenList};
    });
    check();
    return {head,freshUntilMs,projected,meta,check,intact};
  }

  // Starts the publication of this inventory. The caller does not wait for it.
  function publish({sequence,count,inventoryDigest}:Head) {
    const work=ports.PUBLISHED.current({issuer,sequence,count,inventoryDigest}).catch(()=>null);
    if(ports.background)ports.background(work);
  }

  const operator=naming
    ? (...args:Parameters<typeof emailVaultOperator>)=>nameVaultOperator(...args,member?.profile)
    : emailVaultOperator;
  const scopedStore=(until?:number)=>operator(profile,{
    transaction:work=>ledger.transaction(work,()=>ensure(until===undefined||now()<until)),
    async status(d){
      try{
        ensure(hash(d));
        const {head,meta,projected,check,freshUntilMs}=await snapshot();
        const h=meta.histories.find(item=>item.credentialDigest===d);
        ensure(h&&h.slots.length===2);
        const matched=h.slots.map(({list,index})=>projected.find(slot=>
          slot.list===(list==='jose'?keyId:tokenList)&&slot.index===index)?.status);
        ensure(matched[0]&&matched[0]===matched[1]);
        if(matched[0]!=='valid')return matched[0];
        // Spec 463 §3.2. A list has 131,072 entries from its first
        // publication and a new credential takes a slot whose bit is already
        // zero. The lists that are live now therefore already say "valid" for
        // it. An offer needs a live, verified set of this issuer that is not
        // ahead of this ledger. It does not wait for a set that names the new
        // inventory: that one is published after the answer.
        const published=await ports.PUBLISHED.held();
        check();
        ensure(published&&published.issuer===issuer&&Number.isSafeInteger(published.sequence)&&
          published.sequence>=1&&published.sequence<=head.sequence&&Number.isSafeInteger(published.freshUntilMs)&&
          now()<published.freshUntilMs&&published.freshUntilMs<=now()+300_000&&now()<freshUntilMs);
        // A credential that changed is offered again only from lists that
        // carry the change. Until then a stranger still reads the old answer.
        const since=meta.changes?.[d];
        if(since!==undefined&&published!.sequence<since){publish(head);return 'unknown';}
        if(!same(head,published))publish(head);
        return 'valid';
      }catch{return 'unknown';}
    },
  },async origin=>core.createCredentialStatusHistory(origin));

  const store=scopedStore();
  async function verifyEnrollment(r:Reservation,subject:string,sealed:Sealed) {
    const o=r.observation as unknown as Observation;
    let credentialSubject:object={mailboxVerified:true};
    // The member type has its own definition, policy and lifetime under the same issuer and key.
    const second=naming&&r.type==='EstateMember';
    ensure(!second||member);
    const typed=second?member!.profile:profile;
    const pins=typed.pins;
    if(naming){
      const facts=r.observation as Record<string,unknown>;
      ensure(!sealed.receipt&&!r.receiptRef&&hash(sealed.digest)&&(second||r.type==='NameRegistered'));
      credentialSubject=second?{id:facts.subject,estate:facts.estate,origin:facts.origin}:{name:facts.name,epoch:facts.epoch};
      ensure(!second||facts.subject===subject);
    } else {
      const {request,holder,estate,origin,mailboxVersion}=o;
      ensure(receipt&&sealed.receipt&&r.receiptRef&&hash(sealed.digest));
      const receiptPayload=await verifyEmailReceipt(sealed.receipt,receipt,{request,holder,estate,origin,mailboxVersion,
        challenge:o.operationId,audience,offerRef:r.offerRef,receiptRef:r.receiptRef},now());
      ensure(receiptPayload.iat===seconds(r.observedAt)&&receiptPayload.exp===seconds(o.expiresAt));
    }
    // This is a pre-publication enrollment check. Full VC verification
    // remains at the recipient after the signed lists have been released.
    const {payload,protectedHeader}=await compactVerify(sealed.credential,profile.publicKeyJwk,{algorithms:['ES256']});
    ensure(eq(protectedHeader,{alg:'ES256',typ:'vc+jwt',kid:profile.did+'#'+keyId}));
    const issuedAt=seconds(r.observedAt);
    const validFrom=new Date(issuedAt*1000).toISOString();
    const document={'@context':['https://www.w3.org/ns/credentials/v2',typed.context],
      id:'urn:uuid:'+r.offerRef,type:['VerifiableCredential',typed.typeId],issuer:profile.did,holder:subject,
      validFrom,validUntil:new Date((issuedAt+typed.lifetimeSeconds)*1000).toISOString(),
      credentialSubject,credentialProfile:pins,credentialStatus:bitstringStatusEntries({
        index:r.slots.bitstring,revocationList:profile.revocationList,suspensionList:profile.suspensionList,
      })};
    ensure(digest(document)===sealed.digest&&eq(document,JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(payload))));
    ensure(eq(sealed.issuance,{type:'ap.issuance.v1',digest:sealed.digest,issuerKeyId:keyId,
      credentialType:typed.typeId,issuedTo:subject.split(':')[2],subject,issuedAt:validFrom,...pins,
      observationDigest:r.evidenceDigest,reservationDigest:digest(r),grant:r.grant}));
    ensure(eq(sealed.history,core.createCredentialStatusHistory({issuer,credentialDigest:sealed.digest,
      issuanceDigest:digest(sealed.issuance),policyDigest:pins.policyDigest,issuedAt,
      slots:[{list:'jose',index:r.slots.bitstring},{list:tokenList,index:r.slots.token}]})));
  }

  // Keep the shared inventory private. A name reservation is scoped to one offer
  // profile and grant, including on a retry that finds an already sealed document.
  function accepts(r:Reservation){
    if(!naming)return true;
    const expected=r.type==='NameRegistered'?input:r.type==='EstateMember'?member:undefined;
    return !!expected && r.profileDigest===digest(expected.profile) && r.grant.leafDigest===expected.grantDigest;
  }
  const vault:Services['ISSUER_VAULT']={
    ...store,
    async read(key){
      ensure(hash(key));
      const entry=await store.read(key);
      ensure(!entry||accepts(entry.reservation));
      return entry;
    },
    async reserve(key,r){
      if(!ledger.reserved(key))ledger.prepare(); // while the holder and the registration are checked
      try{
        const release=await confirmed(key,r);
        try{
          // A retry returns the stored winner, which may belong to the other Home.
          const entry=await scopedStore(release.freshUntil).reserve(key,r);
          ensure(accepts(entry.reservation));
          return entry;
        }
        catch(e){trace('reserve_refused');throw e;}
      }finally{ledger.forget();}
    },
    async enroll(key,d,sealed){
      ensure(hash(key)&&hash(d));
      const entry=await store.read(key);
      ensure(entry&&accepts(entry.reservation)&&digest(entry.reservation)===d);
      if(entry.sealed){ensure(entry.sealed.digest===sealed.digest);return entry;}
      // The registration was read from the chain before the reservation
      // existed and again before the key signed. Here only the holder release
      // and the issuer's standing are rechecked.
      ledger.prepare(); // beside those two checks
      try{
        const release=await authorize(key,entry.reservation,false);
        try{await verifyEnrollment(entry.reservation,release.subject,sealed);}
        catch(e){trace('enroll_verification_refused');throw e;}
        trace(now()<release.freshUntil?'enroll':'enroll_expired',release.freshUntil-now());
        ensure(now()<release.freshUntil);
        try{return await scopedStore(release.freshUntil).enroll(key,d,sealed);}
        catch(e){trace('enroll_write_refused');throw e;}
      }finally{ledger.forget();}
    },
  };
  /**
   * Suspend, reinstate or revoke one issued credential. The issuer's own
   * account signed this exact command, checked at a final block. It does not
   * ask for the issuer's standing: an issuer whose grant has ended must still
   * be able to withdraw what it issued. (Publishing does ask for it.)
   */
  async function change(input:unknown,signature:Hex):Promise<ChangeReply> {
    const refused=(reason:string):ChangeReply=>({state:'refused',reason});
    let command:ReturnType<typeof statusCommand>;
    try {command=statusCommand(input);}catch{return refused('invalid_command');}
    const answer=async(state:'recorded'|'duplicate'):Promise<ChangeReply>=>{
      const {meta}=await ledger.open();
      const h=meta.histories.find(x=>x.credentialDigest===command.credentialDigest);
      const events=(h?.events??[]) as {after:'valid'|'suspended'|'revoked'}[];
      ensure(events.length);
      // Started again on a repeat: the first call may have stopped here.
      publish(meta.head);
      return {state,sequence:meta.head.sequence,revision:events.length,status:events.at(-1)!.after};
    };
    if(command.issuer!==issuer)return refused('other_issuer');
    // A change that was recorded stays recorded, whatever the age of its signature.
    const prior=await ledger.recorded(command.operationId);
    if(prior)return eq(prior.command,command)?answer('duplicate'):refused('operation_conflict');
    const mandate=command.policyDigest===pins.policyDigest?grantDigest:
      member&&command.policyDigest===member.profile.pins.policyDigest?member.grantDigest:undefined;
    if(!mandate||command.mandateDigest!==mandate)return refused('other_mandate');
    const approval=await ports.TRUST.approvesStatusChange?.(command,signature);
    trace(approval?'change_approved':'change_not_approved');
    if(!approval||now()>=approval.freshUntil*1000)return refused('not_signed_by_issuer');
    try {
      return await answer(await ledger.change({command,signature},()=>ensure(now()<approval.freshUntil*1000)));
    }catch(e) {
      const reason=(e as {reason?:unknown}).reason??(e as Error).message;
      if(typeof reason==='string'&&reasons.includes(reason))return refused(reason);
      throw e;
    }
  }

  return {
    vault,change,
    /** Holds a current token for new data keys, for a write that is about to be asked for. It opens nothing. */
    async ready() {await wrapper.ready?.();},
    async current(d:string) {
      let step='lookup';
      try {
        ensure(hash(d));
        const entry=await ledger.lookup(d);
        trace(entry?'current_found':'current_unknown_reservation');
        ensure(entry);
        step='authorize';
        const r=entry.reservation;
        ensure(accepts(r));
        const mailbox=digest({issuer,type:r.type,operation:naming?r.observation.operationId:r.observation.request});
        ensure(entry.key===mailbox || (!naming&&entry.key===emailAttemptKey({credentialDigestOf:digest},mailbox,r.operationId)));
        const approval=await authorize(mailbox,r);
        step='unchanged';
        entry.unchanged();
        ensure(approval.reservationDigest===d);
        return approval;
      }catch{trace('current_refused_at_'+step);return null;}
    },
    source:{
      async projection(){
        const started=now();
        const {head,freshUntilMs,projected,intact}=await snapshot();
        return {head:{...head,freshUntilMs},slots:projected,check(){
          ensure(started<=now()&&now()<freshUntilMs);
          intact();
        }};
      },
      async current():Promise<VerifiedStatusHead|null> {
        try {const {head,freshUntilMs}=await snapshot();return {...head,freshUntilMs};}catch{return null;}
      },
      async restore(head:VerifiedStatusHead){ensure(head);return (await snapshot(head)).projected;},
      async authorizeRelease(head:VerifiedStatusHead){
        try {ensure(head);await snapshot(head);return true;}catch{return false;}
      },
    },
  };
}
