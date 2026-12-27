// Offline interoperability against an explicitly selected candidate package.
import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createTrqpBinding, trqpRoute } from '../src/trqp.ts';

const source=process.env.AP_ISSUER_CORE;
if (!source) throw Error('Set AP_ISSUER_CORE to a built candidate source tree.');
const load=(file:string)=>import(pathToFileURL(resolve(source,'packages/issuer-trust',file)).href);
const core=await load('dist/index.js');
const { AT, BADGE, TOWN_CHAIN, caip, fourLinkChain }=await load('test/unit/world.ts');
const c=await fourLinkChain();
const i=c.world.input({issuer:'',accreditation:{uid:c.issuerUid,chainId:TOWN_CHAIN},trustedRoots:[]});
const query={entity_id:caip(TOWN_CHAIN,c.issuer),authority_id:c.rootDigest,action:'attest',resource:BADGE,
  context:{locator:'eip155:'+TOWN_CHAIN+':'+c.issuerUid}};
const hash=(s:string)=>'0x'+s.repeat(64);
const scope={ role:'issuer', definitionDigest:hash('1'), policyDigest:hash('2'), purpose:'partner', audience:'example', assurance:'exact' };
const policy={ type:'RecognitionPolicyV1', localRoot:c.rootDigest, from:AT-10, until:AT+100, distrustedRoots:[],
  rules:[{effect:'recognize',remoteRoot:hash('3'),scope,from:AT-5,until:AT+50}] };
const recognize={ entity_id:hash('3'), authority_id:c.rootDigest, action:'govern',resource:core.recognitionResource(scope) };
let pinnedDigest=core.publicResourceDigest(policy);
let lookups=0;
const binding=createTrqpBinding(core,{
  async locate(tuple){
    lookups++;
    assert.deepEqual(tuple,bare);
    return query.context.locator;
  },
  async authorization(){return {roots:[c.rootDoc],chains:i.chains,documents:i.documents,
    status:i.status,statusOrigins:i.statusOrigins,now:()=>AT};},
  async recognition(){return {policy,pinnedDigest,freshUntil:AT+80};},
  now:()=>AT,
});
async function request(kind:'authorization'|'recognition',body:object) {
  const req=new Request('https://door.example.invalid/trqp/'+kind,{
    method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body),
  });
  const response=await trqpRoute(req,kind,binding);
  const value=await response.json();
  assert.equal(response.status,200,JSON.stringify(value));
  return value;
}

const {context,...bare}=query;
const answer=await request('authorization',query);
assert.equal(answer.authorized,true);
assert.equal(answer.context['ap:path'].length,3);
assert.equal(lookups,0);
assert.equal((await request('authorization',{...query,context:{locator:'bad'}})).authorized,false);
assert.equal(lookups,0);
const indexed=await request('authorization',bare);
assert.equal(indexed.authorized,true);
assert.deepEqual(indexed.context['ap:path'],answer.context['ap:path']);
assert.equal(indexed.context.locator,context.locator);
assert.equal(lookups,1);
c.world.setStatus(c.estateLink,'suspension');
assert.equal((await request('authorization',bare)).authorized,false);
assert.equal(lookups,2);
const suspended=await request('authorization',query);
assert.equal(suspended.authorized,false);
assert.equal(suspended.context['ap:reason'],'suspended');
c.world.setBits.clear();
c.commons.down=true;
const unavailable=await request('authorization',query);
assert.equal(unavailable.authorized,false);
assert.equal(unavailable.context['ap:decision'],'indeterminate');
assert.equal((await request('recognition',recognize)).recognized,true);
pinnedDigest=hash('4');
const stale=await request('recognition',recognize);
assert.equal(stale.recognized,false);
assert.equal(stale.context['ap:decision'],'indeterminate');
console.log('TRQP returned both explicit and directory-backed three-link authorizations, suspension, unavailable chain, direct recognition and policy-pin mismatch.');
