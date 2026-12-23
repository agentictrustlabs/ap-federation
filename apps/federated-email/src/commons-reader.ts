// A read token is usable only on the compiled Commons gateway. Neither a
// redirect, CCIP lookup nor another chain's configuration can receive it.
import {createPublicClient,http,numberToHex} from 'viem';
import {profile,type HeaderReader} from './commons-qbft.js';

export function commonsClient(token:string|undefined,batch=false) {
  if(typeof token!=='string'||!token||/\s/.test(token))throw Error('missing_read_binding');
  return createPublicClient({cacheTime:0,ccipRead:false,transport:http(profile.rpc,{
    batch,retryCount:0,timeout:3500,
    methods:{include:['eth_chainId','eth_blockNumber','eth_getBlockByNumber','eth_getCode','eth_call']},
    fetchOptions:{redirect:'manual',credentials:'omit',cache:'no-store',headers:{authorization:'Bearer '+token}},
    onFetchResponse(response){if(!response.ok)throw Error('commons_unavailable');},
  })});
}

export function commonsHeaders(token:string):HeaderReader {
  // Only used within the serialized checkpoint object. A batch bypasses
  // single-method gateway caches and combines bounded successor reads.
  const client=commonsClient(token,true);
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
