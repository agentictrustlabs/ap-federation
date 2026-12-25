// Spec 464 §4. Volatile state for the duration of one `registered` request.
// The proof stays with the issuing service. The vault and the custody broker
// can only ask whether a particular reservation still has a live holder
// authorization, and they receive the binding it was given for.
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import type {IssuerProfile,NameRequest,Reservation} from '@ap-federation/federated-email';
import type {NameAction} from './name-authority.js';
import type {NameServices} from './name-worker.js';
import type {ChallengeRef} from './challenge-release.js';

export interface NameConfirmation {
  subject:string;validUntil:number;freshUntil:number;
  /** The private request the reservation's digest commits to. */
  binding:{request:string;holder:string;estate:string;origin:string;audience:string};
}
export interface VerifiedName {current(ref:ChallengeRef):Promise<NameConfirmation|null>}
type Active={action:NameAction;request:NameRequest;proof:string;profile:IssuerProfile};
const ref=(r:ChallengeRef)=>digest({requestDigest:r.requestDigest,evidenceDigest:r.evidenceDigest,operationId:r.operationId});

export class NameRelease {
  private pending=new Map<string,Active>();
  enter(r:Omit<Reservation,'slots'>,a:Active){
    const key=ref(r);
    const {verification,...facts}=r.observation as Record<string,unknown>;
    const {subject,request,holder,origin,audience,estate,validUntil,operationId,quoteDigest,name}=a.request;
    if(a.action.operation!=='registered'||a.action.reference!==r.operationId||operationId!==r.operationId||
      a.profile.account!==r.issuer||r.type!=='NameRegistered'||!verification||
      !Number.isSafeInteger(validUntil)||digest({subject,request,holder,origin,audience,estate,operationId,quoteDigest,name})!==r.requestDigest||
      digest(facts)!==r.evidenceDigest||this.pending.has(key))
      throw Error('release_unavailable');
    this.pending.set(key,structuredClone(a));
    return ()=>{this.pending.delete(key);};
  }
  async current(input:ChallengeRef,authority:Pick<NameServices['AUTHORITY'],'confirmedUntil'>,now=Date.now):Promise<NameConfirmation|null>{
    try {
      const key=ref(input),active=this.pending.get(key);
      if(!active)return null;
      const {request,action,profile,proof}=active;
      const until=await authority.confirmedUntil(request,action,profile,proof);
      const freshUntil=Math.min(until,request.validUntil,now()+30_000);
      if(!Number.isSafeInteger(freshUntil)||now()>=freshUntil||this.pending.get(key)!==active)return null;
      const {subject,validUntil,holder,estate,origin,audience}=request;
      return {subject,validUntil,freshUntil,binding:{request:request.request,holder,estate,origin,audience}};
    }catch{return null;}
  }
}
