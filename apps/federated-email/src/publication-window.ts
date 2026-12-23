// A single private publisher round trip spans several list signatures.
// Keep the projection in this object only. A restart, changed ledger or
// expired grant aborts the round. The final release requires fresh standing.
import {ensure,type Slot} from './issuer-ledger.js';
import type {VerifiedStatusHead} from './issuer-vault.js';

export interface Projection {
  head:VerifiedStatusHead;
  slots:Slot[];
  check():void;
}
export class PublicationWindows {
  #active=new Map<string,Projection>();
  constructor(private now=Date.now) {}
  async open(read:()=>Promise<Projection>){
    const sweep=()=>{
      for(const [key,value] of this.#active)if(value.head.freshUntilMs<=this.now())this.#active.delete(key);
      ensure(this.#active.size<6);
    };
    sweep();
    const p=await read();
    sweep();
    p.check();
    const id=crypto.randomUUID();
    this.#active.set(id,p);
    return {id,head:{...p.head}};
  }
  check(id:string,action:'current'|'restore'|'finish'){
    const p=this.#active.get(id);
    ensure(p);
    try {
      ensure(this.now()<p.head.freshUntilMs);
      p.check();
      if(action==='restore')return structuredClone(p.slots);
      if(action==='finish')this.#active.delete(id);
      else ensure(action==='current');
      return {...p.head};
    } catch (e) {
      this.#active.delete(id);
      throw e;
    }
  }
  close(id:string){this.#active.delete(id);}
}
