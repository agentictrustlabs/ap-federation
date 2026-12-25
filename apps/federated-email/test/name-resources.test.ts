// Spec 464 §4. The naming station's public definitions.
import {readFileSync} from 'node:fs';
import {expect,it} from 'vitest';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import worker,{stationResources,emailResources,memberResources} from '../src/email-resources.js';
import {nameStation} from '../src/stations.js';
import {facetTypeSets,memberLifetimeSeconds,memberStation,sameTypes} from '../src/member-station.js';

const config=readFileSync(new URL('../names/resources/wrangler.toml',import.meta.url),'utf8');
const origin=config.match(/^PUBLIC_ORIGIN = "([^"]+)"/m)![1]!;
const env={STATION:'names',PUBLIC_ORIGIN:origin,RESOURCE_DIGEST:config.match(/^RESOURCE_DIGEST = "([^"]+)"/m)![1]!};
const memberDigest=config.match(/^MEMBER_RESOURCE_DIGEST = "([^"]+)"/m)![1]!;
const both={...env,MEMBER_RESOURCE_DIGEST:memberDigest};
const get=(url:string,e:object=env)=>worker.fetch(new Request(url),e as typeof env);

it('publishes the pinned NameRegistered v1 subject schema, policy and context',async()=>{
  const {descriptor,schema,definition,context,policy}=stationResources(nameStation,origin);
  expect(credentialDigestOf(descriptor)).toBe(env.RESOURCE_DIGEST);
  for(const [url,value] of [[origin+'/.well-known/ap-name-resources.json',descriptor],[definition.id,definition],
      [schema.$id,schema],[descriptor.policy,policy],[descriptor.terms,{'@context':context}]] as const) {
    const response=await get(url);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(value);
  }
  expect(definition.id).toBe(origin+'/credentials/NameRegistered/1');
  expect(Object.keys(schema.properties)).toEqual(['name','epoch']);
  expect(schema.required).toEqual(['name','epoch']);
  expect(schema.additionalProperties).toBe(false);
  expect(policy.assurance).toBe('finalized-registry-ownership');
  expect(policy.requiredEvidence).toEqual(['finalized-owner','chain-bound-holder','registration-epoch']);
  expect(policy.requests.every(rule=>rule.maxRetentionSeconds===0&&!rule.onwardSharing)).toBe(true);
});

it('serves one station per deployment and never the other one\'s names',async()=>{
  expect((await get(origin+'/.well-known/ap-email-resources.json')).status).toBe(404);
  expect((await get(origin+'/credentials/EmailVerified/1')).status).toBe(404);
  // An email host does not answer with naming definitions, and a mixed or unknown setting serves nothing.
  expect((await get(origin+'/.well-known/ap-name-resources.json',
    {PUBLIC_ORIGIN:origin,RESOURCE_DIGEST:credentialDigestOf(emailResources(origin).descriptor)})).status).toBe(404);
  expect((await get(origin+'/.well-known/ap-name-resources.json',{...env,STATION:'other'})).status).toBe(503);
  expect((await get(origin+'/.well-known/ap-name-resources.json',{...env,EMAIL_ISSUER_ADDRESS:'0x'+'1'.repeat(40)})).status).toBe(503);
  // No DID document before the issuer's agent is pinned.
  expect((await get(origin+'/a/0x'+'1'.repeat(40)+'/did.json')).status).toBe(404);
});

// Spec 465 §4. The naming issuer's second type, at its own addresses.
it('publishes the pinned EstateMember v1 definition beside the unchanged naming one',async()=>{
  const {descriptor,schema,definition,context,policy,pins}=memberResources(origin);
  expect(credentialDigestOf(descriptor)).toBe(memberDigest);
  // The values an operator copies into the member profile and its grants. Reproduced here from the code.
  expect(origin).toBe('https://names.agenticprimitives.net');
  expect(pins).toEqual({definitionDigest:'0xef593005e33546248445e5a5ce6d66993edde564da0d68fdca7dc1a1caf30faa',
    policyDigest:'0x0d1ff39fed42434e977adbdc0b44c6792925be3b63541295b2c5901a0dff1570'});
  expect(descriptor.contextDigest).toBe('0x6d8847936af9c887a082b85bfc18471c92169c0e9b010ee47785824fb1159188');
  expect(memberDigest).toBe('0xb1d06bfdd39c063d2fa1b7173461c8d473a7e9308c20b4375183fb13afb30e6b');
  const urls=[[origin+'/.well-known/ap-member-resources.json',descriptor],[definition.id,definition],[schema.$id,schema],
    [descriptor.policy,policy],[descriptor.terms,{'@context':context}]] as const;
  for(const [url,value] of urls) {
    const response=await get(url,both);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(value);
    // Without its pin this host does not serve the member type.
    expect((await get(url)).status).toBe(404);
  }
  expect(definition.id).toBe(origin+'/credentials/EstateMember/1');
  expect(descriptor.terms).toBe(origin+'/credentials/EstateMember/terms/v1');
  expect(Object.keys(schema.properties)).toEqual(['id','estate','origin']);
  expect(schema.required).toEqual(['id','estate','origin']);
  expect(schema.additionalProperties).toBe(false);
  expect(Object.keys(context)).toEqual(['holder','credentialProfile','definitionDigest','policyDigest','estate','origin']);
  expect(policy.assurance).toBe('estate-attested-membership');
  expect(policy.requiredEvidence).toEqual(['estate-attestation','holder-binding']);
  expect(policy.maxLifetimeSeconds).toBe(30*86400);
  expect(memberLifetimeSeconds).toBe(30*86400);
  expect(policy.requests.every(rule=>rule.maxRetentionSeconds===0&&!rule.onwardSharing)).toBe(true);
  // Every naming resource is the same bytes at the same address with or without the member type.
  const names=stationResources(nameStation,origin);
  expect(credentialDigestOf(names.descriptor)).toBe(env.RESOURCE_DIGEST);
  for(const url of [origin+'/.well-known/ap-name-resources.json',names.definition.id,names.schema.$id,names.descriptor.policy,names.descriptor.terms]) {
    const [plain,joined]=[await get(url),await get(url,both)];
    expect(joined.status).toBe(200);
    expect(await joined.text()).toBe(await plain.text());
    expect(joined.headers.get('etag')).toBe(plain.headers.get('etag'));
    expect(joined.headers.get('cache-control')).toBe(plain.headers.get('cache-control'));
  }
  // No address of one type is an address of the other, and the two share no digest.
  expect(urls.map(([url])=>url).filter(url=>[names.definition.id,names.schema.$id,names.descriptor.policy,names.descriptor.terms].includes(url))).toEqual([]);
  expect(pins.definitionDigest).not.toBe(names.pins.definitionDigest);
  expect(pins.policyDigest).not.toBe(names.pins.policyDigest);
});

it('serves the member type only from the naming host and only under its exact pin',async()=>{
  const url=origin+'/.well-known/ap-member-resources.json';
  expect((await get(url,{...both,MEMBER_RESOURCE_DIGEST:env.RESOURCE_DIGEST})).status).toBe(503);
  expect((await get(origin+'/.well-known/ap-name-resources.json',{...both,MEMBER_RESOURCE_DIGEST:env.RESOURCE_DIGEST})).status).toBe(503);
  // An email host has no second type.
  const mail={PUBLIC_ORIGIN:origin,RESOURCE_DIGEST:credentialDigestOf(emailResources(origin).descriptor)};
  expect((await get(origin+'/.well-known/ap-email-resources.json',mail)).status).toBe(200);
  expect((await get(url,mail)).status).toBe(404);
  expect((await get(origin+'/.well-known/ap-email-resources.json',{...mail,MEMBER_RESOURCE_DIGEST:memberDigest})).status).toBe(503);
});

it('lets a key facet list its station\'s type, or the naming issuer\'s two types, and nothing else',()=>{
  const id=(s:{type:string})=>'https://x.example/'+s.type;
  const [email,name,member]=['EmailVerified','NameRegistered','EstateMember'].map(type=>id({type}));
  const mail=facetTypeSets({type:'EmailVerified'} as never,id),names=facetTypeSets(nameStation,id),members=facetTypeSets(memberStation,id);
  expect(sameTypes([email],mail)).toBe(true);
  for(const listed of [[name],[email,name],[email,member],[],[email,email]]) expect(sameTypes(listed,mail)).toBe(false);
  expect(sameTypes([name],names)).toBe(true);
  expect(sameTypes([name,member],names)).toBe(true);
  expect(sameTypes([member,name],names)).toBe(true);
  for(const listed of [[member],[email],[name,email],[name,name],[name,member,email],[],'x',undefined]) expect(sameTypes(listed,names)).toBe(false);
  expect(sameTypes([name,member],members)).toBe(true);
  expect(sameTypes([name],members)).toBe(false);
  expect(sameTypes([member],members)).toBe(false);
});
