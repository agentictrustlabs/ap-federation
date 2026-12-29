// The issuer stations have a separate workload issuer and a private transport.
// AKCS rechecks every token, purpose, evidence and tenant after this edge check.
import {importJWK,jwtVerify} from 'jose';

const host='https://email-kms.agenticprimitives.net';
const issuer='https://ap1-email-workloads.faithnet.internal';
const audience='ap1-email-workloads';
const scopes=new Map([
  ['commons-email-v1',['receipt','bitstring','publication','token','vc']],
  ['commons-email-vault-v1',['data']],
  ['ap1-email-holder-v1',['holder']],
  ['ap1-root-operator-v1',['account','relay']],
  ['commons-email-operator-v1',['account','relay']],
  // Spec 464 §4. The naming station's tenants. It signs no connection receipt.
  ['commons-names-v1',['bitstring','publication','token','vc']],
  ['commons-names-vault-v1',['data']],
  ['ap1-name-holder-v1',['holder']],
  ['commons-names-operator-v1',['account','relay']],
]);
const headers=['authorization','x-akcs-tenant-id','x-akcs-request-id','x-akcs-timestamp',
  'x-akcs-body-sha256','content-type','idempotency-key'];
const failure=(status=403)=>new Response(null,{status,headers:{'cache-control':'no-store'}});
// The second naming lane may request the issuer signature or its own holder
// signature only. Status, vault, deployment and other Home keys are excluded.
const additionalNames=new Map([['ap3-name-holder-v1',['holder']],['commons-names-v1',['vc']]]);
interface Env {NAME_HOLDER_TENANT?:string;EMAIL_TRANSPORT:{fetch(request:Request):Promise<Response>};EMAIL_WORKLOAD_X:string}

export async function custody(req:Request,env:Env):Promise<Response>{
  try {
    const url=new URL(req.url);
    if(url.origin!==host||url.href!==host+url.pathname||req.headers.has('content-encoding'))return failure(404);
    const tenant=req.headers.get('x-akcs-tenant-id')??'';
    if(env.NAME_HOLDER_TENANT!==undefined&&env.NAME_HOLDER_TENANT!=='ap3-name-holder-v1')return failure();
    const roles=(env.NAME_HOLDER_TENANT?additionalNames:scopes).get(tenant);
    const data=tenant==='commons-email-vault-v1'||tenant==='commons-names-vault-v1';
    const read=req.method==='GET';
    if(!roles||(!read&&req.method!=='POST')|| (data
      ? read||!/^\/v1\/data-keys\/(generate|unwrap)$/.test(url.pathname)
      : !/^\/v1\/keys\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\/(sign|public-key)$/.test(url.pathname) ||
        read!==url.pathname.endsWith('/public-key')))return failure(404);
    const auth=req.headers.get('authorization')??'';
    if(auth.length>4096||!auth.startsWith('Bearer ')||!/^[\w-]{43}$/.test(env.EMAIL_WORKLOAD_X))return failure();
    const jwk=await importJWK({kty:'OKP',crv:'Ed25519',x:env.EMAIL_WORKLOAD_X},'EdDSA');
    const {payload:p,protectedHeader:h}=await jwtVerify(auth.slice(7),jwk,{issuer,audience,algorithms:['EdDSA'],
      requiredClaims:['iat','nbf','sub','exp'],maxTokenAge:'240s'});
    const role=roles.find(r=>tenant+'-'+r===p.sub);
    if(!role||p.aud!==audience||h.kid!=='akcs-pilot-1'||p.iat!>Math.floor(Date.now()/1000)||
      p.nbf!==p.iat!-5||p.exp!==p.iat!+30&&!(p.exp===p.iat!+240&&
        (role==='account'||role==='relay'||read&&['vc','token'].includes(role))))return failure();
    const kept=new Headers();
    for(const name of headers){const v=req.headers.get(name);if(v)kept.set(name,v);}
    const len=Number(req.headers.get('content-length')??'0');
    if(!Number.isSafeInteger(len)||len<0||len>65536||read&&req.body!==null)return failure(413);
    let body:ArrayBuffer|undefined;
    if(!read){
      if(req.headers.get('content-type')!=='application/json'||!req.body)return failure(400);
      const chunks=new Uint8Array(65536);
      const reader=req.body.getReader();
      let n=0;
      while(true){const {value,done}=await reader.read();if(done)break;
        if(n+value.length>chunks.length){await reader.cancel();return failure(413);}
        chunks.set(value,n);n+=value.length;
      }
      if(n===0||len&&n!==len)return failure(400);
      body=chunks.buffer.slice(0,n);
    }
    const out=await env.EMAIL_TRANSPORT.fetch(new Request('http://127.0.0.1:8794'+url.pathname,
      {method:req.method,headers:kept,redirect:'manual',body:body??null,signal:AbortSignal.timeout(7000)}));
    if(out.redirected||out.status>=300&&out.status<400||!out.headers.get('content-type')?.startsWith('application/json'))return failure(502);
    return new Response(out.body,{status:out.status,headers:{'cache-control':'no-store','content-type':'application/json','x-content-type-options':'nosniff'}});
  }catch{return failure();}
}
export default {fetch:custody};
