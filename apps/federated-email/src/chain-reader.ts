// Spec 464 §2. A read-only client for one pinned chain gateway. The token is
// usable only on that gateway: no redirect, CCIP lookup or other chain's
// configuration can receive it. Same rules as commons-reader.ts, with
// receipts allowed because the naming station matches registrar events.
import {createPublicClient,http,numberToHex} from 'viem';
import type {HeaderReader} from './qbft-chain.js';

export function chainClient(rpc:string,token:string|undefined) {
  if(typeof token!=='string'||!token||/\s/.test(token))throw Error('missing_read_binding');
  const base=new URL(rpc);
  if(base.protocol!=='https:'||base.origin+'/'!==base.href&&base.origin!==rpc)throw Error('invalid_read_binding');
  const endpoint=base.origin;
  // Viem schedules batches by URL and AbortSignal. Each private request gets
  // its own scheduler so no subrequest (or token) is shared across events.
  const {signal}=new AbortController();
  const transport=http(endpoint,{
    batch:{batchSize:24},retryCount:0,timeout:3500,
    methods:{include:['eth_chainId','eth_blockNumber','eth_getBlockByNumber','eth_getCode','eth_call','eth_getTransactionReceipt']},
    fetchOptions:{redirect:'manual',credentials:'omit',cache:'no-store',headers:{authorization:'Bearer '+token}},
    fetchFn:async(url,init)=>{
      if(String(url).replace(/\/$/,'')!==endpoint||typeof init?.body!=='string')throw Error('chain_unavailable');
      const calls=JSON.parse(init.body) as {id:number}[];
      const ids=new Set(calls.map(c=>c.id));
      const response=await fetch(url,{...init,signal:AbortSignal.timeout(3500)});
      if(!response.ok)throw Error('chain_unavailable');
      const rows=await response.json();
      if(!Array.isArray(rows)||rows.length!==calls.length||
        !rows.every(r=>r?.jsonrpc==='2.0'&&ids.delete(r.id))||ids.size)
        throw Error('invalid_rpc_batch');
      return Response.json(rows);
    },
  });
  return createPublicClient({cacheTime:0,ccipRead:false,transport:options=>{
    const inner=transport(options);
    const request:typeof inner.request=(input,opts)=>inner.request(input,{...opts,signal});
    return {...inner,request};
  }});
}

export function chainHeaders(rpc:string,token:string):HeaderReader {
  const client=chainClient(rpc,token);
  return {
    chainId:()=>client.request({method:'eth_chainId'}),
    height:()=>client.request({method:'eth_blockNumber'}),
    async header(n) {
      const h=await client.request({method:'eth_getBlockByNumber',params:[numberToHex(n),false]});
      if(!h)throw Error('missing_header');
      return h;
    },
  };
}
