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
/** Ring 0 spec 466 L37. That location covers half a continent: objects asked for
 * there answered from Denver, Dallas, Seattle and San Jose, 80 to 250 ms from
 * the same chain, and an object stays where it is first made. These numbers are
 * the ones measured beside the chains. A wrong number costs time, nothing else. */
export const HEAD_OBJECT:number=8;
export const READ_OBJECTS:readonly number[]=[8,9,10,11,13,16,17,18];
/** Where this object runs, for the operator who chooses the numbers. */
export async function whereAmI():Promise<string> {
  const res=await fetch('https://www.cloudflare.com/cdn-cgi/trace');
  return /^colo=([A-Z]{3})$/m.exec(await res.text())?.[1]??'unknown';
}
export const headName=(epoch:string,n=HEAD_OBJECT)=>epoch+'@'+NEAR+(n?'.'+n:'');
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

/** How long a question that names a height may wait for a proof that reaches it. */
export const HEAD_REACH_MS=4_000;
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
  /** For a decision. Keeps the head current for the next one.
   * `atLeast` is the height the caller is about to check a fact at (L48). A kept
   * head can be a few seconds old, and a fact from one second ago is above it:
   * the check would refuse something true and the person would start over. So a
   * head below that height is not given while a newer one can be proved within
   * `HEAD_REACH_MS`. It is a question about time only. What is given is still a
   * head this object proved, and the caller judges it exactly as before. */
  async wanted(atLeast=0):Promise<Checkpoint|null> {
    this.#asked=Date.now();
    let head=await this.current();
    if(Number.isSafeInteger(atLeast)&&atLeast>0)
      for(const until=Date.now()+HEAD_REACH_MS;head&&head.height<atLeast&&Date.now()<until;){
        const before:number=head.height;
        head=await this.#proof();
        if(head&&head.height<atLeast&&head.height===before)await new Promise(r=>setTimeout(r,100));
      }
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
  ns.get(ns.idFromName(headName(epoch)),{locationHint:NEAR});

/** The proved height an earlier object for this epoch reached: the region's
 * first, then the bare epoch's. Asked only while this object has none of its
 * own, and proved again like any stored height. Never asks itself. */
export async function takenOver(ns:Namespace,self:DurableObjectId,epoch:string):Promise<Checkpoint|undefined> {
  for(const name of [headName(epoch,0),epoch]) {
    const id=ns.idFromName(name);
    if(id.equals(self))continue;
    if(name!==epoch&&ns.idFromName(epoch).equals(self))continue; // the oldest asks nobody
    const head=await (ns.get(id) as Stored).stored();
    if(head)return head;
  }
  return undefined;
}
