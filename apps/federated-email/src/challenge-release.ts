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

// A continuation is a volatile rendezvous for one in-flight operation. Its
// identifier is not authority. Each update consumes a NEW live holder proof
// through the existing authority, over the identical action and full binding.
export class ConfirmationRun {
  private closed=false;
  private busy=false;
  private count=0;
  private readonly end:number;
  private readonly active:Active;
  constructor(a:Active,private readonly now:()=>number) {
    this.active=structuredClone(a);
    this.end=Math.min(now()+120_000,a.request.validUntil);
  }
  close(){this.closed=true;}
  proof(){
    if(this.closed || this.now()>=this.end)throw Error('challenge_unavailable');
    return this.active.proof;
  }
  async renew(proof:string,authority:Services['AUTHORITY']){
    if(this.busy||this.count>=16||proof===this.proof())return false;
    this.busy=true;
    try {
      const candidate=await authority.redeem(proof,structuredClone(this.active.action));
      if(!candidate||digest({binding:candidate})!==digest({binding:this.active.request})||
          this.closed||this.now()>=this.end)return false;
      this.active.proof=proof;
      this.count++;
      return true;
    }finally{this.busy=false;}
  }
}

export class ChallengeRelease {
  private pending=new Map<string,Active & {run?:ConfirmationRun}>();
  private runs=new Map<string,ConfirmationRun>();
  open(id:string,a:Active,now:()=>number) {
    if(!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id)||
        this.runs.has(id)||!['confirm','resume'].includes(a.action.operation)||!a.action.challenge)
      throw Error('challenge_unavailable');
    const run=new ConfirmationRun(a,now);
    this.runs.set(id,run);
    return {run,close:()=>{run.close();this.runs.delete(id);}};
  }
  async renew(id:string,proof:string,authority:Services['AUTHORITY']){
    const run=this.runs.get(id);
    return !!run && await run.renew(proof,authority);
  }
  enter(r:Omit<Reservation,'slots'>,a:Active,run?:ConfirmationRun){
    const {limits,...binding}=a.request;
    const key=ref(r);
    if((a.action.operation!=='confirm'&&a.action.operation!=='resume')||
      a.action.challenge!==r.operationId || a.profile.account!==r.issuer ||
      digest(binding)!==r.requestDigest || digest(r.observation)!==r.evidenceDigest || this.pending.has(key))
      throw Error('challenge_unavailable');
    this.pending.set(key,{...structuredClone(a),run});
    return ()=>{this.pending.delete(key);};
  }
  async current(input:ChallengeRef,authority:Services['AUTHORITY'],now=Date.now):Promise<Confirmation|null>{
    try {
      const key=ref(input),active=this.pending.get(key);
      if(!active || !authority.confirmedUntil)return null;
      const {request,action,profile,run}=active;
      const proof=run?.proof()??active.proof;
      let until=await authority.confirmedUntil(request,action,profile,proof);
      // A recheck can overlap a renewal. Always check the replacement too.
      const latest=run?.proof();
      if(latest&&latest!==proof)until=await authority.confirmedUntil(request,action,profile,latest);
      const freshUntil=Math.min(until,request.validUntil,now()+30_000);
      if(!Number.isSafeInteger(freshUntil)||now()>=freshUntil||this.pending.get(key)!==active)return null;
      return {subject:request.subject,validUntil:request.validUntil,freshUntil};
    }catch{return null;}
  }
}
