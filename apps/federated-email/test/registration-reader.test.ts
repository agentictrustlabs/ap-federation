// Ring 0 spec 466 L24. The checks run in an object near the chains.
import {expect,it,vi} from 'vitest';
vi.mock('cloudflare:workers',()=>({DurableObject:class{constructor(public ctx:unknown,public env:unknown){}},WorkerEntrypoint:class{constructor(public ctx:unknown,public env:unknown){}}}));
import NameRegistrations,{NameOwners,readerName} from '../src/name-registrations-worker.js';

const account=('0x'+'2'.repeat(39)+'b') as `0x${string}`;
function world(answer:unknown) {
  const verify=vi.fn(async()=>answer),locate=vi.fn(async()=>answer);
  const get=vi.fn((_:unknown,_o?:object)=>({verify,locate}));
  return {verify,locate,get,env:{READERS:{idFromName:(n:string)=>n,get}}};
}
it('sends a check and a search to one named object near the chains, and returns its answer unchanged',async()=>{
  const w=world({ok:false}),service=new NameRegistrations({} as never,w.env as never);
  expect(await service.verifyNameRegistration({name:'a.me'} as never,{chainId:3,account},7)).toEqual({ok:false});
  expect(w.verify).toHaveBeenCalledWith({name:'a.me'},{chainId:3,account},7);
  await service.locateName('a.me',{chainId:3,account});
  expect(w.locate).toHaveBeenCalledWith('a.me',{chainId:3,account},false);
  await service.locateName('a.me',{chainId:3,account},true);
  expect(w.locate).toHaveBeenLastCalledWith('a.me',{chainId:3,account},true);
  expect(w.get.mock.calls).toEqual(Array(3).fill(['read-11@wnam',{locationHint:'wnam'}]));
});
it('gives every account an object, and a malformed one no error that differs',()=>{
  expect(new Set(Array.from({length:16},(_,i)=>readerName('0x'+'1'.repeat(39)+i.toString(16)))).size).toBe(8);
  expect(readerName(undefined)).toBe('read-8@wnam');
});
it('never turns an unanswered object into an owner',async()=>{
  const w=world(null);
  w.verify.mockRejectedValue(Error('gone'));
  const service=new NameOwners({} as never,{...w.env,POINTERS:{settled:async()=>null}} as never);
  expect(await service.verifyOwner({subject:'eip155:3:'+account,name:'a.me',operationId:'0x'+'1'.repeat(64),epoch:0,nowSeconds:Math.floor(Date.now()/1000)})).toBe(false);
});
