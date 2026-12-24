// Spec 464 §4. The naming station's public definitions.
import {readFileSync} from 'node:fs';
import {expect,it} from 'vitest';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import worker,{stationResources,emailResources} from '../src/email-resources.js';
import {nameStation} from '../src/stations.js';

const config=readFileSync(new URL('../names/resources/wrangler.toml',import.meta.url),'utf8');
const origin=config.match(/^PUBLIC_ORIGIN = "([^"]+)"/m)![1]!;
const env={STATION:'names',PUBLIC_ORIGIN:origin,RESOURCE_DIGEST:config.match(/^RESOURCE_DIGEST = "([^"]+)"/m)![1]!};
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
