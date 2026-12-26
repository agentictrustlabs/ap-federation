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
