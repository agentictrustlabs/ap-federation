// Public issuer projections. Only the definition inputs are immutable.
// No session, mail, vault, custody or challenge bindings belong here.
import {buildIssuerDidDocument} from '@agenticprimitives/registry-kit';
import {credentialDigestOf,jcsCanonicalize} from '@agenticprimitives/verifiable-credentials';
import {profile} from './commons-qbft.js';
import type {createFacetReader} from './facet-reader.js';

export const emailFacetKeys=Object.freeze({
  'es256-vc-jose':'issuer-key:vc-jose:email-verified-v1',
  'es256-sd-jwt':'issuer-key:sd-jwt:email-verified-v1',
});

export function emailResources(origin:string) {
  const url=new URL(origin);
  if (origin!==url.origin || url.protocol!=='https:' || url.port || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(url.hostname))
    throw Error('Invalid credential resource origin');
  const id=origin+'/credentials/EmailVerified/1';
  const terms=origin+'/credentials/terms/v1';
  const context=Object.fromEntries(['holder','credentialProfile','definitionDigest','policyDigest','mailboxVerified']
    .map(term=>[term,terms+'#'+term]));
  const schema={
    $id:id+'/subject.json',$schema:'https://json-schema.org/draft/2020-12/schema',
    type:'object',properties:{mailboxVerified:{const:true}},required:['mailboxVerified'],additionalProperties:false,
  };
  const definition={
    id,version:'1',jsonSchema:{uri:schema.$id,digest:credentialDigestOf(schema)},
    issuerKinds:['service'],disclosure:{alwaysDisclosed:['mailboxVerified'],selectivelyDisclosable:[]},
  };
  const definitionDigest=credentialDigestOf(definition);
  const policy={
    type:'CredentialTypePolicyV1',version:'1',definitionDigest,
    subjectKinds:['person'],issuerKinds:['service'],assurance:'independent-mailbox-control',
    requiredEvidence:['mailbox-challenge','holder-binding'],maxEvidenceAgeSeconds:300,maxLifetimeSeconds:86400,
    statusMethods:['BitstringStatusListEntry'],suites:['es256-vc-jose'],
    requests:['name-sponsorship','peer-verification'].map(purpose=>({
      purpose,selectors:['mailboxVerified'],maxRetentionSeconds:0,onwardSharing:false,
    })),
  };
  const pins={definitionDigest,policyDigest:credentialDigestOf(policy)};
  const descriptor={
    type:'ap.email.resources.v1',definition:id,schema:schema.$id,policy:id+'/policy.json',terms,
    pins,contextDigest:credentialDigestOf(context),
  };
  return {definition,schema,policy,pins,context,descriptor};
}

type Env={
  PUBLIC_ORIGIN:string;
  RESOURCE_DIGEST:string;
  EMAIL_ISSUER_ADDRESS?:string;
  TRUST_FACETS?:Pick<ReturnType<typeof createFacetReader>,'liveness'>;
  PUBLICATION?:{serve(url:string):Promise<{body:string;contentType:string}|null>};
};

// Home's exact statusListUrl paths. Never dispatch a caller-supplied URL,
// a different list number, or an alternate encoding to the private publisher.
const vc=encodeURIComponent(emailFacetKeys['es256-vc-jose']);
const token=encodeURIComponent(emailFacetKeys['es256-sd-jwt']);
const lists=new Map([
  ['/status/revision','application/ap-status-revision+jwt'],
  [`/status/${vc}/revocation/0`,'application/vc+jwt'],
  [`/status/${vc}/suspension/0`,'application/vc+jwt'],
  [`/status/${token}/token/0`,'application/statuslist+jwt'],
]);

async function liveResource(target:URL,env:Env,definition:string){
  const address=env.EMAIL_ISSUER_ADDRESS;
  if(!address||!/^0x(?!0{40}$)[0-9a-f]{40}$/.test(address))return null;
  if(target.href===env.PUBLIC_ORIGIN+'/a/'+address+'/did.json'){
    const live=await env.TRUST_FACETS?.liveness();
    if(!Array.isArray(live)||live.length!==2||!Object.entries(emailFacetKeys).every(([suite,id])=>
      live.some(({keyId,live,facet})=>live===true&&keyId===id&&facet.keyId===id&&facet.suite===suite&&
        facet.subjectAgent===address&&facet.credentialTypes.length===1&&facet.credentialTypes[0]===definition)))
      throw Error('issuer_facets_unavailable');
    const document=buildIssuerDidDocument({address,host:target.host},{
      accounts:['eip155:'+profile.chainId+':'+address],
      facets:live.map(row=>row.facet),statusBaseUrl:env.PUBLIC_ORIGIN+'/status',
    });
    return {body:jcsCanonicalize(document),contentType:'application/did+json'};
  }
  const contentType=lists.get(target.pathname);
  if(!contentType||target.href!==env.PUBLIC_ORIGIN+target.pathname)return null;
  const published=await env.PUBLICATION?.serve(env.PUBLIC_ORIGIN+target.pathname);
  if(!published||published.contentType!==contentType||typeof published.body!=='string'||
    !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(published.body))throw Error('publication_unavailable');
  return {body:published.body,contentType};
}

export default {
  async fetch(request:Request,env:Env):Promise<Response>{
    const fail=(status:number)=>new Response(null,{status,headers:{'Cache-Control':'no-store',
      ...(status===405?{Allow:'GET, HEAD'}:{})}});
    if(!['GET','HEAD'].includes(request.method))return fail(405);
    try {
      const {definition,schema,policy,context,descriptor}=emailResources(env.PUBLIC_ORIGIN);
      const target=new URL(request.url);
      if(target.origin!==env.PUBLIC_ORIGIN || target.search || target.hash)return fail(404);
      if(credentialDigestOf(descriptor)!==env.RESOURCE_DIGEST)return fail(503);
      const resources=new Map<string,[object,string]>([
        [env.PUBLIC_ORIGIN+'/.well-known/ap-email-resources.json',[descriptor,'application/json']],
        [descriptor.definition,[definition,'application/json']],
        [descriptor.policy,[policy,'application/json']],
        [descriptor.schema,[schema,'application/schema+json']],
        [descriptor.terms,[{'@context':context},'application/ld+json']],
      ]);
      const entry=resources.get(target.href);
      if(!entry){
        const live=await liveResource(target,env,definition.id);
        if(!live)return fail(404);
        return new Response(request.method==='HEAD'?null:live.body,{headers:{
          'Access-Control-Allow-Origin':'*','Content-Type':live.contentType,
          'X-Content-Type-Options':'nosniff','Cache-Control':'no-store',
        }});
      }
      const [resource,mime]=entry;
      const etag='"'+credentialDigestOf(resource)+'"';
      const headers={
        'Access-Control-Allow-Origin':'*','Content-Type':mime,'X-Content-Type-Options':'nosniff',
        'Cache-Control':resource===descriptor?'public, max-age=60':'public, max-age=86400, immutable',
        ETag:etag,
      };
      if(request.headers.get('If-None-Match')===etag)return new Response(null,{status:304,headers});
      return new Response(request.method==='HEAD'?null:jcsCanonicalize(resource),{headers});
    }catch{return fail(503);}
  },
};
