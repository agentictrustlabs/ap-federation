import {expect,it} from 'vitest';
import {PublicationWindows,type Projection} from '../src/publication-window.js';

it('keeps a single projection bounded and one-shot, without retaining a caller mutation',async()=>{
  let now=1,intact=true;
  const slots:Projection['slots']=[{list:'test',status:'valid',index:3}];
  const head:Projection['head']={issuer:'issuer',sequence:1,count:1,inventoryDigest:'0x01',freshUntilMs:5};
  const read=async()=>({slots,head,check(){if(!intact)throw Error('changed');}});
  const w=new PublicationWindows(()=>now);
  const first=await w.open(read);
  first.head.sequence=99;
  expect(w.check(first.id,'current')).toEqual(head);
  const restored=w.check(first.id,'restore');
  if(Array.isArray(restored))restored[0]!.status='suspended';
  expect(w.check(first.id,'restore')).toEqual(slots);
  expect(w.check(first.id,'finish')).toEqual(head);
  expect(()=>w.check(first.id,'finish')).toThrow();
  const second=await w.open(read);
  intact=false;
  expect(()=>w.check(second.id,'current')).toThrow();
  intact=true;
  expect(()=>w.check(second.id,'restore')).toThrow();
  const third=await w.open(read);
  now=5;
  expect(()=>w.check(third.id,'current')).toThrow();
  now=1;
  expect(()=>w.check(third.id,'restore')).toThrow();
  for(let i=0;i<6;i++)await w.open(read);
  await expect(w.open(read)).rejects.toThrow();
  now=6;head.freshUntilMs=15;
  // A closed or evicted window is never recreated for a caller.
  const w2=new PublicationWindows(()=>now);
  const active=await w2.open(read);
  w2.close(active.id);
  expect(()=>w2.check(active.id,'restore')).toThrow();
});
