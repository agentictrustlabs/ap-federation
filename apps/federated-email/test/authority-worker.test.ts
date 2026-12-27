import {expect,it,vi} from 'vitest';
import ConnectAuthority,{ProofLedger} from '../src/authority-worker.js';

vi.mock('cloudflare:workers',()=>({WorkerEntrypoint:class {},DurableObject:class {}}));

it('keeps ledger handles and implementation helpers off the Cloudflare RPC surface',async()=>{
  // Cloudflare registers methods from the compiled prototypes. A TypeScript
  // privacy modifier alone would leave both helpers externally callable.
  const methods=(prototype:object)=>Object.getOwnPropertyNames(prototype).filter(k=>k!=='constructor').sort();
  expect(methods(ConnectAuthority.prototype)).toEqual(['confirmedUntil','current','fetch','mailbox','redeem']);
  expect(methods(ProofLedger.prototype)).toEqual(['alarm','confirmedUntil','current','mailbox','redeem']);
  const response=await ConnectAuthority.prototype.fetch();
  expect(response.status).toBe(404);
  expect(await response.text()).toBe('');
});
