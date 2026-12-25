// Public issuer projections. Only the definition inputs are immutable.
// No session, mail, vault, custody or challenge bindings belong here.
import {buildIssuerDidDocument} from '@agenticprimitives/registry-kit';
import {credentialDigestOf,jcsCanonicalize} from '@agenticprimitives/verifiable-credentials';
import {profile} from './commons-qbft.js';
import type {createFacetReader} from './facet-reader.js';
import {emailStation,nameStation,type Station} from './stations.js';
import {facetTypeSets,memberStation,sameTypes,type MemberStation} from './member-station.js';

export const emailFacetKeys=emailStation.facetKeys;

export function stationResources(station:Station|MemberStation,origin:string) {
  const url=new URL(origin);
  if (origin!==url.origin || url.protocol!=='https:' || url.port || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(url.hostname))
    throw Error('Invalid credential resource origin');
  const selectors=[...station.selectors];
  const id=origin+'/credentials/'+station.type+'/1';
  const terms=origin+('terms' in station?station.terms:'/credentials/terms/v1');
  const context=Object.fromEntries(['holder','credentialProfile','definitionDigest','policyDigest',...selectors]
    .map(term=>[term,terms+'#'+term]));
  const schema={
    $id:id+'/subject.json',$schema:'https://json-schema.org/draft/2020-12/schema',
    type:'object',properties:structuredClone(station.subject),required:Object.keys(station.subject),additionalProperties:false,
  };
  const definition={
    id,version:'1',jsonSchema:{uri:schema.$id,digest:credentialDigestOf(schema)},
    issuerKinds:['service'],disclosure:{alwaysDisclosed:selectors,selectivelyDisclosable:[]},
  };
  const definitionDigest=credentialDigestOf(definition);
  const policy={
    type:'CredentialTypePolicyV1',version:'1',definitionDigest,
    subjectKinds:['person'],issuerKinds:['service'],assurance:station.assurance,
    requiredEvidence:[...station.requiredEvidence],maxEvidenceAgeSeconds:station.maxEvidenceAgeSeconds,
    maxLifetimeSeconds:station.maxLifetimeSeconds,
    statusMethods:['BitstringStatusListEntry'],suites:['es256-vc-jose'],
    requests:station.requests.map(purpose=>({
      purpose,selectors,maxRetentionSeconds:0,onwardSharing:false,
    })),
  };
  const pins={definitionDigest,policyDigest:credentialDigestOf(policy)};
  const descriptor={
    type:station.descriptor,definition:id,schema:schema.$id,policy:id+'/policy.json',terms,
    pins,contextDigest:credentialDigestOf(context),
  };
  return {definition,schema,policy,pins,context,descriptor};
}
export const emailResources=(origin:string)=>stationResources(emailStation,origin);
/** Spec 465 §4. The member type's own definition, schema, policy, terms and descriptor. */
export const memberResources=(origin:string)=>stationResources(memberStation,origin);

type Env={
  PUBLIC_ORIGIN:string;
  RESOURCE_DIGEST:string;
  EMAIL_ISSUER_ADDRESS?:string;
  /** Absent, this host serves the email station. `names` selects spec 464's. */
  STATION?:string;
  ISSUER_ADDRESS?:string;
  /** Spec 465 §4. Naming station only: the digest of the member type's descriptor. Present, this host serves that type too. */
  MEMBER_RESOURCE_DIGEST?:string;
  TRUST_FACETS?:Pick<ReturnType<typeof createFacetReader>,'liveness'>;
  PUBLICATION?:{serve(url:string):Promise<{body:string;contentType:string}|null>};
};

// Home's exact statusListUrl paths. Never dispatch a caller-supplied URL,
// a different list number, or an alternate encoding to the private publisher.
function statusLists(station:Station) {
  const vc=encodeURIComponent(station.facetKeys['es256-vc-jose']);
  const token=encodeURIComponent(station.facetKeys['es256-sd-jwt']);
  return new Map([
    ['/status/revision','application/ap-status-revision+jwt'],
    [`/status/${vc}/revocation/0`,'application/vc+jwt'],
    [`/status/${vc}/suspension/0`,'application/vc+jwt'],
    [`/status/${token}/token/0`,'application/statuslist+jwt'],
  ]);
}
const lists=new Map([emailStation,nameStation].map(station=>[station,statusLists(station)]));
/** One station per deployment, chosen by the operator and never by a request. */
function stationOf(env:Env) {
  if(env.STATION===undefined){
    // Only the naming issuer has a second type.
    if(env.MEMBER_RESOURCE_DIGEST!==undefined)throw Error('invalid_station');
    return {station:emailStation,address:env.EMAIL_ISSUER_ADDRESS};
  }
  if(env.STATION!=='names'||env.EMAIL_ISSUER_ADDRESS!==undefined)throw Error('invalid_station');
  return {station:nameStation,address:env.ISSUER_ADDRESS};
}

async function liveResource(target:URL,env:Env){
  const {station,address}=stationOf(env);
  const types=facetTypeSets(station,s=>stationResources(s,env.PUBLIC_ORIGIN).definition.id);
  if(!address||!/^0x(?!0{40}$)[0-9a-f]{40}$/.test(address))return null;
  if(target.href===env.PUBLIC_ORIGIN+'/a/'+address+'/did.json'){
    const live=await env.TRUST_FACETS?.liveness();
    if(!Array.isArray(live)||live.length!==2||!Object.entries(station.facetKeys).every(([suite,id])=>
      live.some(({keyId,live,facet})=>live===true&&keyId===id&&facet.keyId===id&&facet.suite===suite&&
        facet.subjectAgent===address&&sameTypes(facet.credentialTypes,types)))||
      live[0]!.facet.credentialTypes.length!==live[1]!.facet.credentialTypes.length)
      throw Error('issuer_facets_unavailable');
    const document=buildIssuerDidDocument({address,host:target.host},{
      accounts:['eip155:'+profile.chainId+':'+address],
      facets:live.map(row=>row.facet),statusBaseUrl:env.PUBLIC_ORIGIN+'/status',
    });
    return {body:jcsCanonicalize(document),contentType:'application/did+json'};
  }
  const contentType=lists.get(station)!.get(target.pathname);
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
      const {station}=stationOf(env);
      const {definition,schema,policy,context,descriptor}=stationResources(station,env.PUBLIC_ORIGIN);
      const target=new URL(request.url);
      if(target.origin!==env.PUBLIC_ORIGIN || target.search || target.hash)return fail(404);
      if(credentialDigestOf(descriptor)!==env.RESOURCE_DIGEST)return fail(503);
      const resources=new Map<string,[object,string]>([
        [env.PUBLIC_ORIGIN+station.wellKnown,[descriptor,'application/json']],
        [descriptor.definition,[definition,'application/json']],
        [descriptor.policy,[policy,'application/json']],
        [descriptor.schema,[schema,'application/schema+json']],
        [descriptor.terms,[{'@context':context},'application/ld+json']],
      ]);
      const descriptors=new Set<object>([descriptor]);
      if(env.MEMBER_RESOURCE_DIGEST!==undefined){
        // The second type of this issuer, at its own addresses and under its own pin.
        const member=memberResources(env.PUBLIC_ORIGIN);
        if(credentialDigestOf(member.descriptor)!==env.MEMBER_RESOURCE_DIGEST)return fail(503);
        const added:[string,[object,string]][]=[
          [env.PUBLIC_ORIGIN+memberStation.wellKnown,[member.descriptor,'application/json']],
          [member.descriptor.definition,[member.definition,'application/json']],
          [member.descriptor.policy,[member.policy,'application/json']],
          [member.descriptor.schema,[member.schema,'application/schema+json']],
          [member.descriptor.terms,[{'@context':member.context},'application/ld+json']],
        ];
        for(const [url,value] of added){
          if(resources.has(url))return fail(503);
          resources.set(url,value);
        }
        descriptors.add(member.descriptor);
      }
      const entry=resources.get(target.href);
      if(!entry){
        const live=await liveResource(target,env);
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
        'Cache-Control':descriptors.has(resource)?'public, max-age=60':'public, max-age=86400, immutable',
        ETag:etag,
      };
      if(request.headers.get('If-None-Match')===etag)return new Response(null,{status:304,headers});
      return new Response(request.method==='HEAD'?null:jcsCanonicalize(resource),{headers});
    }catch{return fail(503);}
  },
};
