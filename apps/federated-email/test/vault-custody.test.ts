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
