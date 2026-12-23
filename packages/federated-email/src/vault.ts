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
export function createIssuerVault(store:VaultStorage, issuer:string, tokenList:string, core:AllocationCore):IssuerVault {
  const digest = core.credentialDigestOf;
  if (!/^[a-zA-Z0-9:_-]{1,256}$/.test(tokenList) || tokenList === 'jose') throw Error('invalid_token_list');
  // The two indexes are internal handoff state, never authoritative questions
  // about a person. The entity is the existing credential.issued record.
  const pending = (key:Hex) => 'credential.handoff:reserved:' + key;
  const complete = (key:Hex) => 'credential.handoff:sealed:' + key;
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
  return {
    read:key => store.transaction(tx=>load(tx,key)),
    async reserve(key,proposed) {
      if (proposed.issuer !== issuer) throw Error('wrong_issuer');
      return store.transaction(async tx=>{
        const existing = await load(tx,key);
        if (existing) return existing;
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
    async enroll(key, reservationDigest, sealed) {
      return store.transaction(async tx=>{
        const previous = await load(tx,key);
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
