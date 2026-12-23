import {readFileSync} from 'node:fs';
import {expect,it} from 'vitest';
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
  expect(config).not.toMatch(/(?:binding|send_email|services|routes|secret)\s*=/);
});
