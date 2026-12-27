// Spec 463 §3.4. One role token per access until ten seconds before it ends.
import {expect,it,vi} from 'vitest';
import {workloadLeases} from '../src/workload-lease.js';

const access={tenantId:'t',keyId:'k',operation:'data-key-generate'};
function setup() {
  let at=1_000_000, n=0;
  const mint=vi.fn(async()=>({token:'token-'+(++n),expiresAt:at+30_000}));
  const check=vi.fn();
  const token=workloadLeases(()=>at);
  return {mint,check,token,advance:(ms:number)=>{at+=ms;},get:(a:object=access)=>token(a,mint,check)};
}

it('reuses a token for the same access and mints again ten seconds before it ends',async()=>{
  const f=setup();
  expect(await f.get()).toBe('token-1');
  f.advance(19_999);
  expect(await f.get()).toBe('token-1');
  expect(f.mint).toHaveBeenCalledOnce();
  f.advance(1);                       // exactly ten seconds left: not enough
  expect(await f.get()).toBe('token-2');
  expect(f.mint).toHaveBeenCalledTimes(2);
  expect(f.check).toHaveBeenCalledTimes(2);
});

it('keeps a separate token for each access and shares one mint between concurrent callers',async()=>{
  const f=setup();
  const [a,b,c]=await Promise.all([f.get(),f.get(),f.get({...access,operation:'data-key-unwrap'})]);
  expect(a).toBe(b);
  expect(c).not.toBe(a);
  expect(f.mint).toHaveBeenCalledTimes(2);
});

it('keeps nothing from a refused, malformed or failed mint',async()=>{
  const f=setup();
  f.check.mockImplementationOnce(()=>{throw Error('pin_mismatch');});
  await expect(f.get()).rejects.toThrow('pin_mismatch');
  f.mint.mockRejectedValueOnce(Error('offline'));
  await expect(f.get()).rejects.toThrow('offline');
  for(const bad of [{token:'',expiresAt:1_030_000},{token:'a b',expiresAt:1_030_000},{token:'x',expiresAt:1_000_000},
    {token:'x',expiresAt:1_060_001},{token:'x',expiresAt:1.5}]){
    f.mint.mockResolvedValueOnce(bad);
    await expect(f.get()).rejects.toThrow('workload_unavailable');
  }
  expect(await f.get()).toMatch(/^token-/);
  expect(await f.get()).toMatch(/^token-/);
  expect(f.mint).toHaveBeenCalledTimes(8);
});
