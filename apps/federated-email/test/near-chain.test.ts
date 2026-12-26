import {expect,it,vi} from 'vitest';
import {nearChain,takenOver} from '../src/near-chain.js';

const id=(name:string)=>({name,equals:(o:{name:string})=>o.name===name,toString:()=>name}) as unknown as DurableObjectId;
const point={height:9,hash:'0x01',stateRoot:'0x02',timestamp:1,epoch:'ep'} as const;

it('names a new object with a location, never the bare epoch',()=>{
  const get=vi.fn((_:DurableObjectId,_o?:object)=>'object');
  expect(nearChain({idFromName:id,get},'ep')).toBe('object');
  expect(String(get.mock.calls[0]![0])).toBe('ep@wnam');
  expect(get.mock.calls[0]![1]).toEqual({locationHint:'wnam'});
});

it('takes the proved height from the bare epoch, and never asks itself',async()=>{
  const stored=vi.fn(async()=>point),get=vi.fn(()=>({stored}));
  expect(await takenOver({idFromName:id,get},id('ep@wnam'),'ep')).toEqual(point);
  expect(await takenOver({idFromName:id,get},id('ep'),'ep')).toBeUndefined();
  expect(stored).toHaveBeenCalledTimes(1);
});
