import {afterEach,expect,it,vi} from 'vitest';
import {fromRlp,numberToHex,toRlp,zeroHash,type Hex} from 'viem';
import {advance,checkBlock,checkGenesis,checkpoint,profile,requireFresh,successor,type Checkpoint,type HeaderReader} from '../src/commons-qbft.js';
import {commonsClient,commonsHeaders} from '../src/commons-reader.js';
import {genesis,roundOne,checkpoint as first,next} from './commons-headers.json';

const validators=checkGenesis(genesis);
const now=Number(next.timestamp);
it('checks the pinned roster, actual round and two distinct Commons signatures',async()=>{
  expect(validators.length).toBe(2);
  expect((await checkBlock(roundOne,1,validators,now)).hash).toBe(roundOne.hash);
  expect(await checkBlock(first,4542,validators,now)).toEqual(checkpoint);
  expect((await successor(checkpoint,next,validators,now)).hash).toBe(next.hash);
  const [pad,roster,,round,seals]=fromRlp(roundOne.extraData as Hex,'hex') as [Hex,Hex[],Hex[],Hex,Hex[]];
  expect(round).toBe('0x01');
  for(const fields of [
    [pad,roster,[],round,seals.slice(1)],
    [pad,roster,[],round,[seals[0]!,seals[0]!]],
    [pad,roster,[],'0x' as Hex,seals],
    [pad,[...roster].reverse(),[],round,seals],
    [pad,roster,[roster[1]!],round,seals],
  ])await expect(checkBlock({...roundOne,extraData:toRlp(fields)},1,validators,now)).rejects.toThrow();
  for(const patch of [{slotNumber:'0x1'},{gasUsed:'0x00'},{number:'0x2'},{stateRoot:zeroHash}])
    await expect(checkBlock({...roundOne,...patch},1,validators,now)).rejects.toThrow();
  await expect(successor(checkpoint,roundOne,validators,now)).rejects.toThrow('parent');
  await expect(successor(checkpoint,next,validators,now-1)).rejects.toThrow('future');
  expect(()=>requireFresh(checkpoint,checkpoint.timestamp+299)).not.toThrow();
  expect(()=>requireFresh(checkpoint,checkpoint.timestamp+300)).toThrow();
});

it('advances only from durable, canonical progress and withholds a moving or stale head',async()=>{
  let saved:Checkpoint|undefined;
  const store={async load(){return saved;},async save(p:Checkpoint){saved=p;}};
  const read:HeaderReader={chainId:async()=>numberToHex(profile.chainId),height:async()=>next.number,
    header:async n=>n===0?genesis:n===4542?first:next};
  const run=(override:Partial<HeaderReader>={},at=now)=>advance({...read,...override},store,()=>at);
  for(const patch of [{chainId:async()=>'0x1'},{height:async()=>'0x7530'},
    {header:async(n:number)=>n===0?genesis:first},{header:async(n:number)=>n===4542?next:genesis}])
    await expect(run(patch)).rejects.toThrow();
  expect(saved).toBeUndefined();
  let count=0;
  expect(await run({height:async()=>count++===0?next.number:numberToHex(4544)})).toBeNull();
  expect(saved?.hash).toBe(next.hash);
  expect(await run()).toEqual(saved);
  await expect(run({height:async()=>first.number})).rejects.toThrow('rollback');
  await expect(run({},now+300)).rejects.toThrow('expired');
  saved={...saved!,stateRoot:checkpoint.hash};
  await expect(run()).rejects.toThrow('replaced');
  saved={...saved!,epoch:'other'};
  await expect(run()).rejects.toThrow('invalid_checkpoint');
});

afterEach(()=>vi.unstubAllGlobals());
it('uses only the pinned read transport and explicit heights, rejecting redirects and missing credentials',async()=>{
  expect(()=>commonsClient(undefined)).toThrow();
  const calls:string[]=[];
  vi.stubGlobal('fetch',async(url:string,options:RequestInit)=>{
    const req=new Request(url,options);
    expect(new URL(req.url).origin).toBe(profile.rpc);
    expect(req.headers.get('authorization')).toBe('Bearer test-only');
    expect(req.redirect).toBe('manual');
    const batch=await req.json() as {id:number;method:string;params:unknown[]}[];
    const results=batch.map(({id,method,params})=>{
      calls.push(method);
      expect(params).toEqual([next.number,false]);
      return {jsonrpc:'2.0',id,result:next};
    });
    if(calls.length>1)return new Response(null,{status:302,headers:{location:'https://outside.invalid'}});
    return Response.json(results);
  });
  const read=commonsHeaders('test-only');
  expect(await read.header(4543)).toEqual(next);
  await expect(read.header(4543)).rejects.toThrow();
  expect(calls).toEqual(['eth_getBlockByNumber','eth_getBlockByNumber']);
});
