import {expect,it} from 'vitest';
import {dataKeys} from './vault-custody.js';
const issuer='eip155:3431798:0x'+'a'.repeat(40);
const at=Date.now();

it('ties record key operations to separate, scoped leases and exact key identity',async()=>{
  const {provider,state,calls}=dataKeys(issuer,at);
  const input={aadContext:{owner:issuer,resource:'credential.handoff:batch:1'}};
  const {plaintextDataKey,...wrapped}=await provider.generateSessionDataKey(input);
  expect(await provider.decryptSessionDataKey({...input,...wrapped})).toEqual(plaintextDataKey);
  await expect(provider.decryptSessionDataKey({...wrapped,aadContext:{owner:'elsewhere'}})).rejects.toThrow();
  await expect(provider.decryptSessionDataKey({...input,...wrapped,keyId:'other'})).rejects.toThrow();
  state.tokenUntil=at;
  await expect(provider.generateSessionDataKey(input)).rejects.toThrow();
  expect(calls()).toBe(3);
});
it('refuses weaker protection, key substitution or transport redirects',async()=>{
  for(const update of [{level:'DEV_LOCAL'},{redirect:true},{keyId:crypto.randomUUID()}]){
    const {provider,state,calls}=dataKeys(issuer,at);
    Object.assign(state,update);
    await expect(provider.generateSessionDataKey({aadContext:{owner:issuer}})).rejects.toThrow();
    expect(calls()).toBe(1);
  }
});

it('uses one role token per operation kind until ten seconds before it ends (spec 463 §3.4)',async()=>{
  const {provider,state,calls,mints,clock}=dataKeys(issuer,at);
  state.tokenUntil=at+30_000;
  const input={aadContext:{owner:issuer,resource:'credential.handoff:batch:1'}};
  const made=[];
  for(let i=0;i<3;i++)made.push(await provider.generateSessionDataKey(input));
  const {plaintextDataKey,...wrapped}=made[0]!;
  expect(await provider.decryptSessionDataKey({...input,...wrapped})).toEqual(plaintextDataKey);
  expect(await provider.decryptSessionDataKey({...input,...wrapped})).toEqual(plaintextDataKey);
  // Five custody calls, two tokens: one to generate, one to unwrap.
  expect([calls(),mints()]).toEqual([5,2]);
  clock.at=at+20_000;
  state.tokenUntil=clock.at+30_000;
  await provider.generateSessionDataKey(input);
  expect(mints()).toBe(3);
  // A kept token is never used past its own end, and a failed mint keeps nothing.
  clock.at+=31_000;
  state.tokenUntil=clock.at;
  await expect(provider.generateSessionDataKey(input)).rejects.toThrow();
  state.tokenUntil=clock.at+30_000;
  await provider.generateSessionDataKey(input);
  expect(mints()).toBe(5);
});
