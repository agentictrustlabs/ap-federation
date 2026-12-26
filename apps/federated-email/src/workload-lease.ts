// Spec 463 §3.4. A workload token is a role bearer: issuer, audience, subject
// and times. It names no digest. Authority for one signature or one data key
// is the bound evidence or the purpose, which stays per operation. Holding the
// token for its own lifetime grants nothing it did not already grant, so one
// token serves every call of the same access until ten seconds before it ends.
// Memory of one isolate only. Nothing is stored, logged or shared.
export interface Lease {token:string;expiresAt:number}
const SPARE_MS=10_000, MAX_LIFE_MS=60_000;

export function workloadLeases(now:()=>number=Date.now) {
  const held=new Map<string,Promise<Lease>>();
  /** `check` validates a fresh lease against the caller's pins and throws on any mismatch. */
  return async function token<T extends Lease>(access:object,mint:()=>Promise<T>,check:(lease:T,at:number)=>void):Promise<string> {
    const key=JSON.stringify(access);
    const current=held.get(key);
    if(current){
      const lease=await current.catch(()=>null);
      if(lease&&lease.expiresAt-now()>SPARE_MS)return lease.token;
      if(held.get(key)===current)held.delete(key);
    }
    const again=held.get(key);
    if(again)return (await again).token;
    const fresh=(async()=>{
      const lease=await mint();
      const at=now();
      check(lease,at);
      if(typeof lease.token!=='string'||!/^[^\s]{1,16384}$/.test(lease.token)||!Number.isSafeInteger(lease.expiresAt)||
        lease.expiresAt<=at||lease.expiresAt>at+MAX_LIFE_MS)throw Error('workload_unavailable');
      return {token:lease.token,expiresAt:lease.expiresAt};
    })();
    held.set(key,fresh);
    try { return (await fresh).token; }
    catch(e){ if(held.get(key)===fresh)held.delete(key); throw e; }
  };
}
