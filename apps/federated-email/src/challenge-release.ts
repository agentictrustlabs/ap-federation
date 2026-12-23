// Volatile state only during a successfully verified OTP or authorized
// recovery. The proof stays with the issuing service. A broker can only ask
// whether a particular reservation still has an active holder authorization.
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import type {Action,EmailRequest,IssuerProfile,Reservation} from '@ap-federation/federated-email';
import type {Services} from './worker.js';

export interface ChallengeRef {requestDigest:string;evidenceDigest:string;operationId:string}
export interface Confirmation {
  subject:string;validUntil:number;freshUntil:number;
}
export interface Verified {current(ref:ChallengeRef):Promise<Confirmation|null>}
type Active={action:Action;request:EmailRequest;proof:string;profile:IssuerProfile};
const ref=(r:ChallengeRef)=>digest({requestDigest:r.requestDigest,evidenceDigest:r.evidenceDigest,operationId:r.operationId});

export class ChallengeRelease {
  private pending=new Map<string,Active>();
  enter(r:Omit<Reservation,'slots'>,a:Active){
    const {limits,...binding}=a.request;
    const key=ref(r);
    if((a.action.operation!=='confirm'&&a.action.operation!=='resume')||
      a.action.challenge!==r.operationId || a.profile.account!==r.issuer ||
      digest(binding)!==r.requestDigest || digest(r.observation)!==r.evidenceDigest || this.pending.has(key))
      throw Error('challenge_unavailable');
    this.pending.set(key,structuredClone(a));
    return ()=>{this.pending.delete(key);};
  }
  async current(input:ChallengeRef,authority:Services['AUTHORITY'],now=Date.now):Promise<Confirmation|null>{
    try {
      const key=ref(input),active=this.pending.get(key);
      if(!active || !authority.confirmedUntil)return null;
      const {request,action,profile,proof}=active;
      const until=await authority.confirmedUntil(request,action,profile,proof);
      const freshUntil=Math.min(until,request.validUntil,now()+30_000);
      if(!Number.isSafeInteger(freshUntil)||now()>=freshUntil||this.pending.get(key)!==active)return null;
      return {subject:request.subject,validUntil:request.validUntil,freshUntil};
    }catch{return null;}
  }
}
