// Run inside the service agent's authorized vault operation. A transaction
// serializes the issuer's allocation inventory, issuance and status writes.
// No OTP, user address, grant token or key reaches this outbox.
import type { Entry, Hex, IssuerVault, IssuerCore } from './contracts.js';

export interface IssuerTransaction {
  /** A tombstone or unreadable row is an error. Only a never-used key is null. */
  read(key:string): Promise<unknown|null>;
  /** Refuse overwrites. Abort the entire transaction on any failed write. */
  create(key:string, value:object): Promise<void>;
  /** Consult the checked, complete B1 inventory including all retired slots. */
  allocated(list:string, index:number): Promise<boolean>;
}
interface VaultStorage {
  transaction<T>(work:(tx:IssuerTransaction)=>Promise<T>): Promise<T>;
  status: IssuerVault['status'];
}
interface AllocationCore extends Pick<IssuerCore,'credentialDigestOf'> {
  allocateStatusListIndex(opts:{ isAllocated:(index:number)=>Promise<boolean>; maxAttempts:number }): Promise<number>;
}

/** Physical key of a new attempt. The holder's private mailbox key stays
 * stable across attempts and is still the only public vault API input. */
export function emailAttemptKey(core:Pick<AllocationCore,'credentialDigestOf'>,mailbox:Hex,challenge:string) {
  return core.credentialDigestOf({mailbox,challenge});
}

export function createIssuerVault(store:VaultStorage, issuer:string, tokenList:string, core:AllocationCore):IssuerVault {
  const digest = core.credentialDigestOf;
  if (!/^[a-zA-Z0-9:_-]{1,256}$/.test(tokenList) || tokenList === 'jose') throw Error('invalid_token_list');
  // The two indexes are internal handoff state, never authoritative questions
  // about a person. The entity is the existing credential.issued record.
  const pending = (key:Hex) => 'credential.handoff:reserved:' + key;
  const complete = (key:Hex) => 'credential.handoff:sealed:' + key;
  const successor = (key:Hex) => 'credential.handoff:successor:' + key;
  const issued = (key:Hex) => 'credential.issued:' + key;
  const history = (key:Hex) => 'credential.status:' + key;
  const allocation = (list:string,i:number) => 'credential.handoff:allocated:' + list + ':' + i;

  async function load(tx:IssuerTransaction,key:Hex):Promise<Entry|null> {
    const reservation = await tx.read(pending(key)) as Entry['reservation'] | null;
    const sealed = await tx.read(complete(key)) as Entry['sealed'] | null;
    if (!reservation && sealed === null) return null;
    if (!reservation || reservation.issuer !== issuer) throw Error('unavailable');
    if (!sealed) return {reservation};
    const record = await tx.read(issued(sealed.digest));
    const current = await tx.read(history(sealed.digest)) as Record<string,unknown> | null;
    if (!record || typeof record !== 'object' || digest(record) !== digest(sealed.issuance) ||
        sealed.issuance.reservationDigest !== digest(reservation) || sealed.issuance.digest !== sealed.digest ||
        !current || current.credentialDigest !== sealed.digest || current.issuanceDigest !== digest(record) ||
        current.issuer !== issuer) throw Error('incomplete_enrollment');
    return {reservation,sealed};
  }

  // A mailbox can outlive an unfinished OTP. Each successor and its slots are
  // appended in a single transaction. Pre-existing rows have no successor.
  async function latest(tx:IssuerTransaction,mailbox:Hex) {
    let key=mailbox;
    let entry=await load(tx,key);
    while(entry && entry.reservation.type==='EmailVerified' && !entry.sealed) {
      const link=await tx.read(successor(key)) as {challenge:string}|null;
      if(link===null)break;
      if(typeof link.challenge!=='string'||!link.challenge)throw Error('reservation_conflict');
      key=emailAttemptKey(core,mailbox,link.challenge);
      const next=await load(tx,key);
      if(!next || next.reservation.operationId!==link.challenge || !canFollow(entry,next.reservation))
        throw Error('reservation_conflict');
      entry=next;
    }
    return {key,entry};
  }
  function canFollow(previous:Entry,proposal:Omit<Entry['reservation'],'slots'>) {
    const old=previous.reservation;
    return !previous.sealed && old.type==='EmailVerified' && proposal.type===old.type &&
      old.requestDigest===proposal.requestDigest && old.profileDigest===proposal.profileDigest &&
      old.operationId!==proposal.operationId && old.observation.operationId===old.operationId &&
      proposal.observation.operationId===proposal.operationId &&
      old.observation.verifiedAt===old.observedAt && proposal.observation.verifiedAt===proposal.observedAt &&
      Number.isSafeInteger(old.observedAt) && Number.isSafeInteger(proposal.observedAt) &&
      old.observation.expiresAt===old.observedAt+300_000 &&
      proposal.observedAt>=old.observation.expiresAt;
  }
  return {
    read:key => store.transaction(async tx=>(await latest(tx,key)).entry),
    async reserve(mailbox,proposed) {
      if (proposed.issuer !== issuer) throw Error('wrong_issuer');
      return store.transaction(async tx=>{
        const {key:previous,entry}=await latest(tx,mailbox);
        if (entry && !canFollow(entry,proposed)) return entry;
        const key=entry ? emailAttemptKey(core,mailbox,proposed.operationId) : mailbox;
        if(entry)await tx.create(successor(previous),{challenge:proposed.operationId});
        async function select(list:string) {
          const index = await core.allocateStatusListIndex({
            isAllocated:async i => (await tx.read(allocation(list,i))) !== null || await tx.allocated(list,i),
            maxAttempts:128,
          });
          await tx.create(allocation(list,index),{key});
          return index;
        }
        const slots = {bitstring:await select('jose'),token:await select(tokenList)};
        const reservation = {...proposed,slots};
        await tx.create(pending(key),reservation);
        return {reservation};
      });
    },
    async enroll(mailbox, reservationDigest, sealed) {
      return store.transaction(async tx=>{
        const {key,entry:previous}=await latest(tx,mailbox);
        if (!previous || digest(previous.reservation) !== reservationDigest ||
            sealed.issuance.reservationDigest !== reservationDigest) throw Error('reservation_conflict');
        if (previous.sealed) {
          if (previous.sealed.digest !== sealed.digest) throw Error('enrollment_conflict');
          return previous;
        }
        await tx.create(issued(sealed.digest),sealed.issuance);
        await tx.create(history(sealed.digest),sealed.history);
        await tx.create(complete(key),sealed);
        return { reservation:previous.reservation, sealed };
      });
    },
    status:key => store.status(key),
  };
}
