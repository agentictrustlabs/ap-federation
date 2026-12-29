import {describe,it,expect,vi} from 'vitest';
import {generateKeyPair,exportJWK,SignJWT} from 'jose';
import {custody} from '../src/custody-gateway.js';
const base='https://email-kms.agenticprimitives.net';
const route='/v1/keys/12345678-1234-1234-1234-123456789abc/sign';
const tenant='commons-email-v1';
const issuer='https://ap1-email-workloads.faithnet.internal';
const key=await generateKeyPair('EdDSA');
const x=(await exportJWK(key.publicKey)).x!;
const fetcher=vi.fn(async(_r:Request)=>Response.json({ok:true}));
const env={EMAIL_TRANSPORT:{fetch:fetcher},EMAIL_WORKLOAD_X:x};
const token=async(sub=tenant+'-receipt',iss=issuer,ttl=30)=>{
  const t=Math.floor(Date.now()/1000);
  return new SignJWT({sub}).setProtectedHeader({alg:'EdDSA',kid:'akcs-pilot-1'}).setIssuer(iss)
    .setAudience('ap1-email-workloads').setNotBefore(t-5).setIssuedAt(t).setExpirationTime(t+ttl).sign(key.privateKey);
};
const request=(auth:string,path=route,who=tenant,body='{}')=>new Request(base+path,{
  method:'POST',headers:{authorization:'Bearer '+auth,'x-akcs-tenant-id':who,cookie:'private','content-type':'application/json'},body});
describe('email key service',()=>{
  it('allows only the selected service, filters headers and prevents caching',async()=>{
    fetcher.mockClear();
    const response=await custody(request(await token()),env);
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const [out]=fetcher.mock.calls[0]!;
    expect(out.url).toBe('http://127.0.0.1:8794'+route);
    expect(out.headers.has('cookie')).toBe(false);
    expect(await out.text()).toBe('{}');
  });
  it('rejects cross-tenant, old issuer, excessive lifetime and unexpected operations before forwarding',async()=>{
    fetcher.mockClear();
    const bearer=await token();
    for(const req of [request('invalid'),request(await token(undefined,'https://akcs-pilot.faithnet.internal')),
      request(await token(undefined,issuer,240)),request(await token(tenant+'-vc',issuer,240)),request(bearer,route,'other'),
      request(bearer,route,'ap1-email-holder-v1'),request(bearer,'/v1/keys'),request(bearer,route+'?foo=1'),
      request(bearer,'/v1/data-keys/unwrap'),request(bearer,route,tenant,'a'.repeat(65537))]){
      expect((await custody(req,env)).ok).toBe(false);
    }
    expect(fetcher).not.toHaveBeenCalled();
  });
  it('rejects upstream redirects without passing through headers',async()=>{
    fetcher.mockResolvedValueOnce(Response.redirect('https://example.invalid'));
    expect((await custody(request(await token()),env)).status).toBe(502);
  });
});

it('limits data-key operations to the separate vault identity over private transport',async()=>{
  const who='commons-email-vault-v1';
  const auth=await token(who+'-data');
  fetcher.mockClear();
  for(const operation of ['generate','unwrap']){
    const path='/v1/data-keys/'+operation;
    expect((await custody(request(auth,path,who),env)).ok).toBe(true);
    expect((await custody(request(await token(),path,who),env)).ok).toBe(false);
    expect((await custody(request(auth,path,tenant),env)).ok).toBe(false);
  }
  expect((await custody(request(auth,route,who),env)).ok).toBe(false);
  expect(fetcher).toHaveBeenCalledTimes(2);
});

it('limits the AP3 naming service to its own holder and the shared naming issuer',async()=>{
  const who='ap3-name-holder-v1',names='commons-names-v1';
  const second={...env,NAME_HOLDER_TENANT:who};
  const signed=async(tenant:string,role:string,path=route)=>request(await token(tenant+'-'+role),path,tenant);
  fetcher.mockClear();
  expect((await custody(await signed(who,'holder'),second)).ok).toBe(true);
  expect((await custody(await signed(names,'vc'),second)).ok).toBe(true);
  expect((await custody(await signed(who,'holder'),env)).ok).toBe(false);
  for(const req of [await signed('ap1-name-holder-v1','holder'),await signed('ap1-email-holder-v1','holder'),
    await signed('commons-email-v1','vc'),await signed('commons-names-operator-v1','account'),
    await signed('commons-names-vault-v1','data','/v1/data-keys/unwrap'),await signed(names,'publication'),
    await signed(names,'token'),await signed(names,'bitstring')])expect((await custody(req,second)).ok).toBe(false);
  expect((await custody(await signed(names,'vc'),{...env,NAME_HOLDER_TENANT:'other'})).ok).toBe(false);
  expect(fetcher).toHaveBeenCalledTimes(2);
});
