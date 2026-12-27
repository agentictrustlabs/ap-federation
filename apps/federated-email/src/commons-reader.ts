// A read token is usable only on the compiled Commons gateway. Neither a
// redirect, CCIP lookup nor another chain's configuration can receive it.
import {createPublicClient,http,numberToHex} from 'viem';
import {profile,type HeaderReader} from './commons-qbft.js';

export function commonsClient(token:string|undefined) {
  if(typeof token!=='string'||!token||/\s/.test(token))throw Error('missing_read_binding');
  // Viem schedules batches by URL and AbortSignal. Give each private
  // request its own scheduler so no subrequest (or token) can be shared
  // across concurrent Worker events. Commons permits up to 50 calls.
  const {signal}=new AbortController();
  const transport=http(profile.rpc,{
    batch:{batchSize:24},retryCount:0,timeout:3500,
    methods:{include:['eth_chainId','eth_blockNumber','eth_getBlockByNumber','eth_getCode','eth_call']},
    fetchOptions:{redirect:'manual',credentials:'omit',cache:'no-store',headers:{authorization:'Bearer '+token}},
    // Viem sorts batch responses by id. Reject missing, repeated or
    // unrelated ids before any result can be associated with a call.
    fetchFn:async(url,init)=>{
      if(url!==profile.rpc+'/'||typeof init?.body!=='string')throw Error('commons_unavailable');
      const calls=JSON.parse(init.body) as {id:number}[];
      const ids=new Set(calls.map(c=>c.id));
      // The scheduler signal scopes the batch. Its actual HTTP request
      // needs an independent deadline (Viem prefers a supplied signal).
      const response=await fetch(url,{...init,signal:AbortSignal.timeout(3500)});
      if(!response.ok)throw Error('commons_unavailable');
      const rows=await response.json();
      if(!Array.isArray(rows)||rows.length!==calls.length||
        !rows.every(r=>r?.jsonrpc==='2.0'&&ids.delete(r.id))||ids.size)
        throw Error('invalid_rpc_batch');
      return Response.json(rows);
    },
  });
  return createPublicClient({cacheTime:0,ccipRead:false,transport:options=>{
    const rpc=transport(options);
    const request:typeof rpc.request=(input,opts)=>rpc.request(input,{...opts,signal});
    return {...rpc,request};
  }});
}

export function commonsHeaders(token:string):HeaderReader {
  // Only used within the serialized checkpoint object. A batch bypasses
  // single-method gateway caches and combines bounded successor reads.
  const client=commonsClient(token);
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
