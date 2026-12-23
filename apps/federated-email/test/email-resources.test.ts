import {readFileSync} from 'node:fs';
import {expect,it,vi} from 'vitest';
import {testCustodian} from './test-custodian.js';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import worker,{emailResources} from '../src/email-resources.js';

const config=readFileSync(new URL('../resources/wrangler.toml',import.meta.url),'utf8');
const origin=config.match(/^PUBLIC_ORIGIN = "([^"]+)"/m)![1]!;
const env={PUBLIC_ORIGIN:origin,RESOURCE_DIGEST:config.match(/^RESOURCE_DIGEST = "([^"]+)"/m)![1]!};
const get=(url:string,options?:RequestInit)=>worker.fetch(new Request(url,options),env);
const resource=origin+'/.well-known/ap-email-resources.json';

it('publishes the pinned EmailVerified v1 subject schema, policy and context',async()=>{
  const {descriptor,schema,definition,context,policy,pins}=emailResources(origin);
  expect(credentialDigestOf(descriptor)).toBe(env.RESOURCE_DIGEST);
  for(const [url,value] of [[resource,descriptor],[definition.id,definition],[schema.$id,schema],
      [descriptor.policy,policy],[descriptor.terms,{'@context':context}]] as const) {
    const response=await get(url);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(value);
    expect((await get(url,{method:'HEAD'})).status).toBe(200);
    expect((await get(url,{headers:{'If-None-Match':response.headers.get('etag')!}})).status).toBe(304);
  }
  expect(pins.definitionDigest).toBe(policy.definitionDigest);
  expect(credentialDigestOf(schema)).toBe(definition.jsonSchema.digest);
  expect(schema.properties).toEqual({mailboxVerified:{const:true}});
  expect(schema.additionalProperties).toBe(false);
  expect(policy.requiredEvidence).toEqual(['mailbox-challenge','holder-binding']);
  expect(policy.requests.every(rule=>rule.maxRetentionSeconds===0&&!rule.onwardSharing)).toBe(true);
});

it('keeps public resources independent of issuer operation and fails closed on configuration drift',async()=>{
  expect((await worker.fetch(new Request(resource),{...env,RESOURCE_DIGEST:'changed'})).status).toBe(503);
  expect((await get(resource,{method:'POST'})).status).toBe(405);
  for(const path of ['/send','/receipt','/challenge','/status','/offer','/.well-known/did.json',
      '/.well-known/ap-email-resources.json?subject=x'])expect((await get(origin+path)).status).toBe(404);
  expect((await get('https://other.invalid/.well-known/ap-email-resources.json')).status).toBe(404);
  expect(config).not.toMatch(/(?:send_email|routes|secret)\s*=/);
  expect([...config.matchAll(/^binding = "(\w+)"\nservice = "([^"]+)"/gm)].map(m=>m.slice(1))).toEqual([
    ['TRUST_FACETS','ap-home-trust-facets-split'],['PUBLICATION','ap-federation-email-publication-split'],
  ]);
});

const address='0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const did='did:web:email.agenticprimitives.net:a:'+address;
const didURL=origin+'/a/'+address+'/did.json';
const vc='issuer-key:vc-jose:email-verified-v1',sd='issuer-key:sd-jwt:email-verified-v1';
const listURLs=[
  ['/status/revision','application/ap-status-revision+jwt'],
  ['/status/issuer-key%3Avc-jose%3Aemail-verified-v1/revocation/0','application/vc+jwt'],
  ['/status/issuer-key%3Avc-jose%3Aemail-verified-v1/suspension/0','application/vc+jwt'],
  ['/status/issuer-key%3Asd-jwt%3Aemail-verified-v1/token/0','application/statuslist+jwt'],
] as const;

function enrolled(){
  const facets=([vc,sd] as const).map(keyId=>({keyId,live:true as const,facet:{
    type:'IssuerKeyFacetV1' as const,subjectAgent:address as `0x${string}`,keyId,
    suite:keyId===vc?'es256-vc-jose' as const:'es256-sd-jwt' as const,
    publicKeyJwk:{...testCustodian().jwk,kty:'EC' as const,crv:'P-256' as const},
    validFrom:'2026-01-01T00:00:00Z',credentialTypes:[emailResources(origin).definition.id],
  }}));
  const liveness=vi.fn(async()=>facets);
  const serve=vi.fn(async(url:string):Promise<{body:string;contentType:string}|null>=>{
    const list=listURLs.find(([path])=>origin+path===url);
    return list?{body:'public.signed.content',contentType:list[1]}:null;
  });
  const pinned={...env,EMAIL_ISSUER_ADDRESS:address,TRUST_FACETS:{liveness},PUBLICATION:{serve}};
  const request=(url:string,method='GET')=>worker.fetch(new Request(url,{method}),pinned);
  return {request,serve,liveness,facets};
}

it('projects only live issuer assertion methods at the pinned lowercase did:web URL',async()=>{
  const {request,serve,liveness,facets}=enrolled();
  const doc=await request(didURL);
  expect(doc.headers.get('Content-Type')).toBe('application/did+json');
  expect(doc.headers.get('Cache-Control')).toBe('no-store');
  const ids=[sd,vc].map(key=>did+'#'+key);
  expect(await doc.json()).toMatchObject({
    id:did,alsoKnownAs:['eip155:3431798:'+address],assertionMethod:ids,
    verificationMethod:ids.map((id,index)=>({id,controller:did,publicKeyJwk:facets[1-index]!.facet.publicKeyJwk})),
    service:[{type:'CredentialStatus',serviceEndpoint:origin+'/status'}],
  });
  const head=await request(didURL,'HEAD');
  expect(head.status).toBe(200);
  expect(await head.text()).toBe('');
  expect(liveness).toHaveBeenCalledTimes(2);
  expect(liveness).toHaveBeenCalledWith();
  expect(serve).not.toHaveBeenCalled();
});

it('serves only canonical signed status publications with the correct media types and no caching',async()=>{
  const {request,serve,liveness}=enrolled();
  for(const [path,expected] of listURLs){
    for(const method of ['GET','HEAD']){
      const response=await request(origin+path,method);
      expect(response.status).toBe(200);
      expect(response.headers.get('content-type')).toBe(expected);
      expect(response.headers.get('cache-control')).toBe('no-store');
      expect(await response.text()).toBe(method==='GET'?'public.signed.content':'');
      expect(serve).toHaveBeenLastCalledWith(origin+path);
    }
  }
  expect(serve).toHaveBeenCalledTimes(8);
  expect(liveness).not.toHaveBeenCalled();
});

it('rejects aliases, query parameters, private operations and writes before any binding call',async()=>{
  const {request,serve,liveness}=enrolled();
  const list=origin+listURLs[1][0];
  for(const url of [didURL,didURL.replace(address,address.toUpperCase()),list])expect((await get(url)).status).toBe(404);
  for(const url of [didURL.replace(address,address.toUpperCase()),didURL.replace(address,address.replace('a','b')),
    list.replaceAll('%3A',':'),list.replaceAll('%3A','%3a'),list.slice(0,-1)+'1',list+'?holder=x',
    list.replace('revocation','token'),list.replace(origin,'https://other.invalid'),origin+'/status/revision?',
    origin+'/liveness',origin+'/serve',origin+'/status/publish',origin+'/session'])
    expect((await request(url)).status).toBe(404);
  for(const url of [didURL,list])expect((await request(url,'POST')).status).toBe(405);
  expect(liveness).not.toHaveBeenCalled();
  expect(serve).not.toHaveBeenCalled();
});

it('withholds incomplete or invalid live data and keeps all static inputs independent',async()=>{
  const {request,serve,liveness,facets}=enrolled();
  const list=origin+listURLs[1][0];
  liveness.mockResolvedValueOnce(facets.slice(0,1))
    .mockResolvedValueOnce([facets[0]!,facets[0]!])
    .mockResolvedValueOnce([{...facets[0]!,facet:{...facets[0]!.facet,credentialTypes:['other']}},facets[1]!])
    .mockRejectedValueOnce(Error('private failure'));
  serve.mockResolvedValueOnce(null)
    .mockResolvedValueOnce({body:'public.signed.content',contentType:'text/html'})
    .mockResolvedValueOnce({body:'<html>gateway</html>',contentType:'application/vc+jwt'})
    .mockRejectedValueOnce(Error('private failure'));
  for(const url of [didURL,list]){
    for(let i=0;i<4;i++){
      const result=await request(url);
      expect(result.status).toBe(503);
      expect(await result.text()).toBe('');
    }
  }
  expect((await request(resource)).status).toBe(200);
});
