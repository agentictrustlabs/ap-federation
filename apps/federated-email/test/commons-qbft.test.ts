import {afterEach,expect,it,vi} from 'vitest';
import {fromRlp,numberToHex,toRlp,zeroHash,type Hex} from 'viem';
import {advance,sameLiveHead,checkBlock,checkGenesis,checkpoint,profile,requireFresh,successor,type Checkpoint,type HeaderReader} from '../src/commons-qbft.js';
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

it('advances only from durable, canonical progress and gives the block it checked when another lands meanwhile, and withholds a stale head',async()=>{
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
  expect(await run({height:async()=>count++===0?next.number:numberToHex(4544)})).toEqual(saved);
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

it('batches independent Commons calls without sharing a scheduler or credentials between clients',async()=>{
  const batches:string[]=[];
  vi.stubGlobal('fetch',async(url:string,options:RequestInit)=>{
    const req=new Request(url,options);
    expect(req.url).toBe(profile.rpc+'/');
    expect(req.redirect).toBe('manual');
    const auth=req.headers.get('authorization')!;
    batches.push(auth);
    const batch=await req.json() as {id:number;method:string}[];
    expect(batch.map(q=>q.method).sort()).toEqual(['eth_blockNumber','eth_chainId']);
    return Response.json(batch.map(({id,method})=>({jsonrpc:'2.0',id,result:method==='eth_chainId'?
      numberToHex(profile.chainId):auth==='Bearer first'?'0x1':'0x2'})).reverse());
  });
  const one=commonsClient('first'),two=commonsClient('second');
  expect(await Promise.all([one.getChainId(),two.getChainId(),one.getBlockNumber(),two.getBlockNumber()]))
    .toEqual([profile.chainId,profile.chainId,1n,2n]);
  expect(batches.sort()).toEqual(['Bearer first','Bearer second']);
});

it('refuses duplicate response ids before mapping a batch to authority checks',async()=>{
  vi.stubGlobal('fetch',async(url:string,options:RequestInit)=>{
    const [first]=await new Request(url,options).json() as {id:number}[];
    const reply={jsonrpc:'2.0',id:first!.id,result:'0x1'};
    return Response.json([reply,reply]);
  });
  const client=commonsClient('test-only');
  const results=await Promise.allSettled([client.getChainId(),client.getBlockNumber()]);
  expect(results.map(r=>r.status)).toEqual(['rejected','rejected']);
});

it('re-observes a durable point only with a matching freshly sealed tip and live chain',async()=>{
  const read:HeaderReader={chainId:async()=>numberToHex(profile.chainId),height:async()=>first.number,
    header:async n=>n===0?genesis:first};
  const test=(patch:Partial<HeaderReader>={},clock=()=>now)=>sameLiveHead({...read,...patch},checkpoint,checkpoint,clock);
  expect(await test()).toBe(true);
  expect(await sameLiveHead(read,undefined,checkpoint,()=>now)).toBe(false);
  expect(await sameLiveHead(read,checkpoint,{...checkpoint,stateRoot:zeroHash},()=>now)).toBe(false);
  for(const patch of [{chainId:async()=>'0x1'},{height:async()=>next.number},
    {header:async(n:number)=>n===0?genesis:next},{header:async()=>first},
    {header:async(n:number)=>n===0?genesis:{...first,extraData:'0x'}},{height:async()=>{throw Error('offline');}}])
    expect(await test(patch)).toBe(false);
  expect(await test({},()=>checkpoint.timestamp+300)).toBe(false);
});
