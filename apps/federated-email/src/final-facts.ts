// Ring 0 spec 466 L18. A fact at a final block is read once.
//
// One issuance verifies a registration five times, and each verification made
// about nine round trips for the same receipts, blocks and state at the same
// heights: 28 seconds inside a holder proof that lives 30, so the last check
// refused it and the whole step ran again. At or below a head whose seals the
// caller has just verified, those answers cannot change, so the first answer
// is kept.
//
// What is never kept: the head itself, which every verification proves anew;
// anything above it, by tag or without a height; an error or an empty answer.
// So a name that changed hands is seen at the first head that holds the change.
import type {PublicClient} from 'viem';
import type {HeaderReader} from './qbft-chain.js';

type Reader=Pick<PublicClient,'getChainId'|'getBlock'|'getTransactionReceipt'|'readContract'>;
/** Memory of one isolate. Values only: a promise belongs to the request that made it. */
export class FinalFacts {
  #kept=new Map<string,unknown>();
  constructor(private readonly most=600){}
  async read<T>(key:string,ask:()=>Promise<T>,final:(value:T)=>boolean):Promise<T> {
    if(this.#kept.has(key))return structuredClone(this.#kept.get(key)) as T;
    const value=await ask();
    if(value!==null&&value!==undefined&&final(value)) {
      if(this.#kept.size>=this.most)this.#kept.delete(this.#kept.keys().next().value!);
      this.#kept.set(key,structuredClone(value));
    }
    return value;
  }
}
/** Ring 0 spec 466 L30. The questions one registration's check asks at a head.
 *
 * The head moves every second, so state at the head is asked again by every
 * check, and it was asked one question at a time. The questions are the same
 * each time. The first check notes them; each later one asks them all together
 * the moment it has proved its own head, at that head. The check itself is
 * unchanged: it takes each answer when it comes to that question, and an answer
 * that failed fails the check. Only questions are kept from one check to the
 * next, never an answer. */
export class HeadQuestions {
  readonly noted=new Map<string,{kind:'readContract'|'getBlock';args:Record<string,unknown>}>();
  #asked=new Map<string,Promise<unknown>>();
  #head?:bigint;
  constructor(private readonly before?:HeadQuestions) {}
  /** Called once, when this check has proved its head. */
  ask(client:Reader,head:number) {
    if(this.#head!==undefined)return;
    this.#head=BigInt(head);
    for(const [key,{kind,args}] of this.before?.noted??[]) {
      const answer=(client[kind] as (a:never)=>unknown)({...args,blockNumber:this.#head} as never) as Promise<unknown>;
      answer.catch(()=>undefined); // judged by whoever takes it
      this.noted.set(key,{kind,args});this.#asked.set(key,answer);
    }
  }
  take<T>(kind:'readContract'|'getBlock',all:Record<string,unknown>,ask:()=>Promise<T>):Promise<T> {
    const {blockNumber,...args}=all;
    if(this.#head===undefined||blockNumber!==this.#head)return ask();
    const {abi:_,...named}=args,key=text([kind,named]);
    if(this.noted.size<32)this.noted.set(key,{kind,args});
    return (this.#asked.get(key) as Promise<T>|undefined)??ask();
  }
}
const text=(v:unknown)=>JSON.stringify(v,(_,x)=>typeof x==='bigint'?x.toString()+'n':x);

/** `scope` names the pinned chain. `head` is the height the caller has proved
 * final in this verification, or null before it has. */
export function finalReads<C extends Reader>(client:C,chainId:number,scope:string,facts:FinalFacts,head:()=>number|null,at?:HeadQuestions) {
  const ask=<T,>(kind:'readContract'|'getBlock',a:unknown,run:()=>Promise<T>)=>at?at.take(kind,a as Record<string,unknown>,run):run();
  const below=(n:unknown)=>{const h=head();return typeof n==='bigint'&&h!==null&&n>=0n&&n<=BigInt(h);};
  return {
    // Asked in earnest until it is the pinned chain's, then kept with its facts.
    getChainId:()=>facts.read(text([scope,'chain']),()=>client.getChainId(),id=>id===chainId&&head()!==null),
    getTransactionReceipt:((a:{hash:string})=>facts.read(text([scope,'receipt',a.hash]),
      ()=>client.getTransactionReceipt(a as never),r=>below(r.blockNumber))) as C['getTransactionReceipt'],
    getBlock:((a?:{blockNumber?:bigint;blockTag?:string})=>below(a?.blockNumber)&&text(Object.keys(a!))==='["blockNumber"]'
      ?facts.read(text([scope,'block',a!.blockNumber]),()=>ask('getBlock',a,()=>client.getBlock(a as never)),b=>b.number===a!.blockNumber&&!!b.hash)
      :client.getBlock(a as never)) as C['getBlock'],
    readContract:((a:{address:string;functionName:string;args?:readonly unknown[];blockNumber?:bigint})=>below(a.blockNumber)
      ?facts.read(text([scope,'call',a.address.toLowerCase(),a.functionName,a.args??[],a.blockNumber]),()=>ask('readContract',a,()=>client.readContract(a as never)),()=>true)
      :client.readContract(a as never)) as C['readContract'],
  };
}
export function finalHeaders(read:HeaderReader,scope:string,facts:FinalFacts,head:()=>number|null):HeaderReader {
  return {chainId:()=>read.chainId(),height:()=>read.height(),
    header:n=>{const h=head();return h!==null&&n<=h?facts.read(text([scope,'header',n]),()=>read.header(n),()=>true):read.header(n);}};
}
