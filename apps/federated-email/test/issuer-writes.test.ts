import {expect,it} from 'vitest';
import {openEnvelope,sealEnvelope} from '@agenticprimitives/vault';
import {createCodec,type Wrapper} from '../src/issuer-envelopes.js';

// Ring 0 spec 466 L42: the two data keys of one write are asked for together.
const account='eip155:41:0x'+'1'.repeat(40);
function custody() {
  const made:{key:Uint8Array;context:string}[]=[];
  let open=0,most=0;
  const context=(x:any)=>JSON.stringify(Object.entries(x.aadContext).sort());
  const wrapper={
    async generateSessionDataKey(input:any) {
      open++;most=Math.max(most,open);
      await new Promise(r=>setTimeout(r,5));open--;
      const key=crypto.getRandomValues(new Uint8Array(32));
      made.push({key,context:context(input)});
      return {plaintextDataKey:key,encryptedDataKey:new Uint8Array([...key.map(b=>b^7),made.length]),keyId:'kek',keyVersion:'1'};
    },
    async decryptSessionDataKey(input:any) {
      const n=input.encryptedDataKey.at(-1)!;
      expect(context(input)).toBe(made[n-1]!.context);
      return input.encryptedDataKey.slice(0,-1).map((b:number)=>b^7);
    },
  } as unknown as Wrapper;
  return {wrapper,made,most:()=>most};
}
const core={sealEnvelope,openEnvelope} as never;

it('seals both records with keys asked for at once, one key each, and wipes them',async()=>{
  const c=custody(),codec=createCodec(account,core,c.wrapper);
  codec.prepare('batch:1');codec.prepare('inventory:1');codec.prepare('batch:1');
  const batch=await codec.seal('batch:1',{a:1}),inventory=await codec.seal('inventory:1',{b:2});
  codec.release();
  expect(c.made).toHaveLength(2);
  expect(c.most()).toBe(2);
  expect(await codec.open('batch:1',batch)).toEqual({a:1});
  expect(await codec.open('inventory:1',inventory)).toEqual({b:2});
  await expect(codec.open('inventory:1',batch)).rejects.toThrow();
  expect(c.made.every(m=>m.key.every(b=>b===0))).toBe(true);
  // Used once: a second record under the same name gets a key of its own.
  await codec.seal('batch:1',{a:3});
  expect(c.made).toHaveLength(3);
});

it('wipes a key nothing was sealed with, and a failed request fails the write',async()=>{
  const c=custody(),codec=createCodec(account,core,c.wrapper);
  codec.prepare('batch:1');codec.release();
  await new Promise(r=>setTimeout(r,20));
  expect(c.made).toHaveLength(1);
  expect(c.made[0]!.key.every(b=>b===0)).toBe(true);
  const refused=createCodec(account,core,{...c.wrapper,generateSessionDataKey:async()=>{throw Error('custody_refused');}} as Wrapper);
  refused.prepare('batch:1');
  await expect(refused.seal('batch:1',{a:1})).rejects.toThrow('custody_refused');
});
