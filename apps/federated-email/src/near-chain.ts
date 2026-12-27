// Ring 0 spec 466 L19. The object that proves a chain's head lives near the chain.
//
// A Durable Object stays where it was first called. Ours were first called by a
// timer that ran in Europe, so the proof of a chain in San Francisco was made
// from Lisbon and Warsaw: four round trips of about 0.9 s each, and a proof is
// refused when a block lands while it runs. An object cannot be moved. A new
// name with a location makes a new one, which takes over the old one's proved
// height once and proves it again against the chain like any stored height.
import type {Checkpoint} from './qbft-chain.js';

export const NEAR='wnam' as const;
/** How long one ask may replay sealed blocks. An object that blocks for thirty
 * seconds is reset by the platform. */
export const CATCH_UP_MS=15_000;
/** How long a proved head answers. Proving one takes about 0.6 s: four
 * questions together, then the header and the height again. */
export const HEAD_KEPT_MS=3_000;
/** While someone is asking, the next proof starts this long after the last one began. */
export const HEAD_AHEAD_MS=1_000;
/** How long after the last question the head is still kept current. */
export const HEAD_ASKED_MS=15_000;

/** Ring 0 spec 466 L26. One proof at a time, shared by all who ask while it
 * runs. While callers ask, the next proof runs before the kept one ends, so a
 * decision that needs a current head does not wait for one. With nobody
 * asking, nothing runs. What is given is always a head this object proved, held
 * to `fresh` again. A refusal is never kept. */
export class HeadAhead {
  #asking?:Promise<Checkpoint|null>;
  #kept?:{head:Checkpoint;at:number};
  #asked=-Infinity;
  #timer?:ReturnType<typeof setTimeout>;
  constructor(private readonly prove:()=>Promise<Checkpoint|null>,private readonly fresh:(head:Checkpoint)=>void) {}
  /** For a decision. Keeps the head current for the next one. */
  async wanted():Promise<Checkpoint|null> {
    this.#asked=Date.now();
    const head=await this.current();
    this.#ahead();
    return head;
  }
  /** One answer. Starts nothing for later. */
  async current():Promise<Checkpoint|null> {
    const kept=this.#kept,age=kept?Date.now()-kept.at:-1;
    if(kept&&age>=0&&age<HEAD_KEPT_MS) {
      try {this.fresh(kept.head);return kept.head;}catch{this.#kept=undefined;}
    }
    return this.#proof();
  }
  #proof() {
    return this.#asking??=(async()=>{
      const at=Date.now();
      try {
        const head=await this.prove();
        this.#kept=head?{head,at}:undefined; // a refusal ends the earlier head too
        return head;
      }catch{this.#kept=undefined;return null;}
    })().finally(()=>{this.#asking=undefined;});
  }
  #ahead() {
    if(this.#timer!==undefined||Date.now()-this.#asked>=HEAD_ASKED_MS)return;
    const wait=Math.max(0,(this.#kept?.at??Date.now())+HEAD_AHEAD_MS-Date.now());
    this.#timer=setTimeout(()=>{
      void this.#proof().finally(()=>{this.#timer=undefined;this.#ahead();});
    },wait);
  }
}
type Stored={stored():Promise<Checkpoint|undefined>};
type Namespace={idFromName(name:string):DurableObjectId;get(id:DurableObjectId,options?:{locationHint?:DurableObjectLocationHint}):unknown};

export const nearChain=<T>(ns:{idFromName(name:string):DurableObjectId;get(id:DurableObjectId,options?:{locationHint?:DurableObjectLocationHint}):T},epoch:string):T=>
  ns.get(ns.idFromName(epoch+'@'+NEAR),{locationHint:NEAR});

/** The proved height the object named by the bare epoch reached. Asked only
 * while this object has none of its own. Never asks itself. */
export async function takenOver(ns:Namespace,self:DurableObjectId,epoch:string):Promise<Checkpoint|undefined> {
  const id=ns.idFromName(epoch);
  if(id.equals(self))return undefined;
  return (ns.get(id) as Stored).stored();
}
