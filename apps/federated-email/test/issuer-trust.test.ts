import {createFacetReader,type FacetCore,type Enrolled} from '../src/facet-reader.js';
import {testCustodian} from './test-custodian.js';
import {loadCore as load} from './checked-core.js';
import {expect,it} from 'vitest';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import {zeroAddress,zeroHash,keccak256,toBytes,numberToHex,type Hex} from 'viem';
import {emailResources,memberResources,stationResources} from '../src/email-resources.js';
import {memberStation} from '../src/member-station.js';
import {nameStation} from '../src/stations.js';
import {issuerQuery,type IssuerProfile} from '@ap-federation/federated-email';
import {createIssuerTrust,RecentEndorsements,type Core,type Pins,type Client,type GrantStatus} from '../src/issuer-trust.js';
import type {Services} from '../src/worker.js';
import {changeHash,type StatusCommand} from '../src/status-change.js';

import {checkpoint,profile} from '../src/commons-qbft.js';
import {genesis,checkpoint as checkpointHeader} from './commons-headers.json';

const at=checkpoint.timestamp+10,chainId=3431798;
const word=(n:number,size=32):Hex=>('0x'+n.toString(16).padStart(size*2,'0')) as Hex;
const rootAddress=word(11,20),issuerAddress=word(12,20);
const root='eip155:'+chainId+':'+rootAddress,issuer='eip155:'+chainId+':'+issuerAddress;
const resourceOrigin='https://mail.example.invalid';
const {descriptor,definition,pins,policy}=emailResources(resourceOrigin);
const scope={...pins,assurance:policy.assurance,purpose:'email.connect',frameworkDigest:word(5),
  audience:word(6,20),selectors:['mailboxVerified'],maxRetentionSeconds:0 as const,onwardSharing:false as const};
const authority={type:'ProtectedRoleGrantV1',role:'accreditor',subject:root,authority:root,
  validFrom:at-120,validUntil:at+3600,parentDigest:null,remainingDepth:1,childRoles:['issuer'],...scope};
const rootDigest=credentialDigestOf(authority);
const granted={...authority,role:'issuer',subject:issuer,remainingDepth:0,childRoles:[],parentDigest:rootDigest};
const query={...scope,role:'issuer' as const,subject:issuer,rootDigest,now:at};
const setup:Pins={chainId,root,issuer,rootDigest,resourceOrigin,resourceDigest:credentialDigestOf(descriptor),
  genesis:word(8),factory:word(9,20),attestationRegistry:word(10,20),agentProfileResolver:word(13,20),
  rootCustodian:word(14,20),issuerCustodian:word(15,20),frameworkDigest:scope.frameworkDigest,
  audience:scope.audience,rpc:'https://chain.example.invalid',
  links:[authority,granted].map((grant,i)=>({grant,signature:word(20+i,65),uid:word(30+i)}))};
const commonsPins:Pins={...setup,genesis:profile.genesisHash,finality:profile.finality,
  deploymentEpoch:profile.deploymentEpoch,rpc:profile.rpc,factory:profile.factory,
  agentProfileResolver:profile.agentProfileResolver,attestationRegistry:profile.attestationRegistry};
const facts={typeId:definition.id,issuerKind:'service' as const,subjectKind:'person' as const,
  assurance:policy.assurance,evidence:policy.requiredEvidence.map(kind=>({kind,observedAt:at-10})),
  suite:'es256-vc-jose' as const,statusMethod:'BitstringStatusListEntry' as const,issuedAt:at-2,expiresAt:at+1200};

const unexpected=()=>{throw Error('Unexpected operation');};
const blocked:Core={protectedRoleAnchor:unexpected,resolveProtectedRole:unexpected,readAgentType:unexpected,checkIssuanceProfile:unexpected};
const unavailable:GrantStatus={read:unexpected};
const options=(client:unknown)=>({now:()=>at,client:client as Client});
it('pins operator identities, definition and disclosure scope before any chain access',async()=>{
  for(const patch of [{issuer:root},{resourceDigest:word(90)},{rootDigest:word(91)},{rpc:'http://insecure.example.invalid'}])
    expect(()=>createIssuerTrust({...setup,...patch},blocked,unavailable)).toThrow();
  const service:Services['TRUST']=createIssuerTrust(setup,blocked,unavailable,options({}));
  for(const patch of [{selectors:['email']},{audience:word(97,20)},{now:at-600},{now:at+1},{subject:root}])
    expect(await service.resolveProtectedRole('EmailVerified',{...query,...patch})).toEqual({decision:'deny'});
  expect(await service.resolveProtectedRole('NameRegistered',query)).toEqual({decision:'deny'});
  expect(await service.checkIssuanceProfile('EmailVerified',pins,facts)).toEqual({decision:'deny'});
});

it('refuses partial Commons settings before any reads',()=>{
  const commons={verifiedHead:async()=>checkpoint};
  for(const patch of [{rpc:setup.rpc},{deploymentEpoch:'rebuild'},{factory:setup.factory},{genesis:setup.genesis},
    {finality:undefined},{attestationRegistry:setup.attestationRegistry}])
    expect(()=>createIssuerTrust({...commonsPins,...patch},blocked,unavailable,{...options({}),commons})).toThrow();
  expect(()=>createIssuerTrust(commonsPins,blocked,unavailable,options({}))).toThrow();
  expect(()=>createIssuerTrust(commonsPins,blocked,unavailable,{commons})).toThrow();
});

it('never substitutes the latest block for unavailable finality',async()=>{
  const tags:string[]=[];
  const service=createIssuerTrust(setup,blocked,unavailable,options({
    getChainId:async()=>chainId,getBlock:async({blockTag}:{blockTag:string})=>{
      if(!blockTag)return {hash:setup.genesis};
      tags.push(blockTag);throw Error('Unknown block');
    }}));
  expect(await service.resolveProtectedRole('EmailVerified',query)).toEqual({decision:'indeterminate'});
  // An undecided read is repeated once. It asks for the finalized block again, never the latest.
  expect(tags).toEqual(['finalized','finalized']);
});

it.each([false,true])('authenticates the current role at one block with Core (QBFT %s)',async qbft=>{
  const configured=qbft?commonsPins:setup;
  const vc=await load('verifiable-credentials'),trust=await load('issuer-trust');
  const core:Core={protectedRoleAnchor:trust.protectedRoleAnchor,readAgentType:trust.readAgentType,resolveProtectedRole:trust.resolveProtectedRole,
    checkIssuanceProfile:vc.checkIssuanceProfile};
  const approved=new Map<string,string>();
  const rows=new Map();
  for(const link of setup.links) {
    const {digest,fields}=trust.protectedRoleAnchor(link.grant,configured.attestationRegistry);
    approved.set(digest,link.signature);
    rows.set(link.uid,{...fields,uid:link.uid,refUID:zeroHash,party2:zeroAddress,bilateralConsentRef:zeroHash,
      epochBucket:1n,revocationEpochBucket:0n});
  }
  let mode='active';
  let reads:Record<string,number>={};
  let prior:Parameters<GrantStatus['read']>[0]|undefined;
  let mismatched=false;
  let observations=0;
  // Reads of the verified block from our own gateway. The second is the closing check.
  let looks=0;
  const commons={async verifiedHead(){
    observations++;
    return mode==='unproven'?null:checkpoint;
  }};
  type Selector={blockNumber?:bigint;blockHash?:Hex;requireCanonical?:boolean};
  const checkBlock=(s:Selector)=>{
    if(qbft ? s.blockHash!==checkpoint.hash || s.requireCanonical!==true || s.blockNumber!==undefined :
      s.blockNumber!==42n)mismatched=true;
  };
  // Controlled RPC responses only. No signer or private key is used.
  const client={
    async getChainId(){return chainId;},
    async getBlockNumber(){
      return BigInt(checkpoint.height+(mode==='advanced'?1:mode==='behind'?-1:0));
    },
    async getBlock({blockTag,blockNumber}:{blockTag?:string;blockNumber?:bigint}){
      if(blockNumber===0n)return {hash:mode==='genesis'?word(700):configured.genesis};
      if(qbft) {
        if(blockTag!==undefined||blockNumber!==BigInt(checkpoint.height))mismatched=true;
        looks++;
        return {number:blockNumber,hash:mode==='forked'||(mode==='replaced'&&looks>=2)?word(67):checkpoint.hash,
          timestamp:BigInt(checkpoint.timestamp-(mode==='old'?301:0)),
          stateRoot:(mode==='state'&&looks>=2)?word(66):checkpoint.stateRoot};
      }
      if(blockTag!=='finalized')checkBlock({blockNumber});
      return {hash:mode==='moved'&&blockNumber===42n?word(82):word(81),number:42n,timestamp:BigInt(at-(mode==='old'?301:4))};
    },
    async getCode(sel:Selector){checkBlock(sel);return '0x6080';},
    async readContract({functionName:f,args,address,...sel}:Selector & {
      functionName:string;args:string[];address:string}){
      checkBlock(sel);
      reads[f]=(reads[f]??0)+1;
      if(f==='getAttestation')return rows.get(args[0]);
      if(f==='isContentRevoked')return mode==='revoked';
      if(f==='isValid')return mode!=='invalid';
      if(f==='getBytes32Property')return keccak256(toBytes(args[0]===rootAddress||mode==='org'?'org':'service'));
      if(f==='isCustodian')return args[0]===(address===rootAddress?setup.rootCustodian:setup.issuerCustodian);
      if(f==='isAccountFromFactory')return mode!=='foreign';
      if(f==='custodianCount')return 1n;
      if(f==='passkeyCount'||f==='custodyEpoch')return 0n;
      if(f==='isValidSignature')return address===rootAddress&&mode!=='signature'&&approved.get(args[0]!)===args[1]?
        '0x1626ba7e':'0xffffffff';
      throw Error('Unknown contract read');
    },
  };
  const status:GrantStatus={async read(q) {
    if(qbft && q.blockHash!==checkpoint.hash)mismatched=true;
    if(mode==='unavailable')throw Error('unavailable');
    const record={query:mode==='replay'?prior!:q,revision:word(500),sequence:5,
      freshUntil:at+(mode==='stale'?0:20),status:mode==='suspended'?'suspended' as const:'valid' as const};
    prior=q;
    const signature=word(400,65);
    approved.set(credentialDigestOf(record),signature);
    return {record,signature:mode==='forged'?word(401,65):signature};
  }};
  const service:Services['TRUST']=createIssuerTrust(configured,core,status,{...options(client),commons,
    now:()=>mode==='late'&&looks>=2?at+20:at});
  expect(await service.checkIssuanceProfile('EmailVerified',pins,facts)).toEqual({decision:'match'});
  for(const patch of [{evidence:[facts.evidence[0]!,facts.evidence[0]!]},{expiresAt:at+86401},{assurance:'local'}])
    expect(await service.checkIssuanceProfile('EmailVerified',pins,{...facts,...patch})).toEqual({decision:'deny'});
  for(const [condition,decision] of Object.entries({
    active:'match',revoked:'deny',org:'deny',suspended:'deny',invalid:'deny',foreign:'deny',signature:'deny',
    forged:'indeterminate',stale:'indeterminate',old:'indeterminate',genesis:'indeterminate',
    replay:'indeterminate',unavailable:'indeterminate',reinstated:'match',
    // A final QBFT block stays valid after the head moves on. It must stay
    // canonical, unchanged and fresh, and our gateway must have reached it.
    ...(qbft?{advanced:'match',behind:'indeterminate',replaced:'indeterminate',forked:'indeterminate',
      state:'indeterminate',unproven:'indeterminate',late:'indeterminate'}:{moved:'indeterminate'}),
  })) {
    mode=condition;observations=0;looks=0;reads={};
    const result=await service.resolveProtectedRole('EmailVerified',query);
    expect(result.decision,condition).toBe(decision);
    if(result.decision==='match') {
      expect([observations,looks]).toEqual(qbft?[1,2]:[0,0]);
      // Each call (including after reinstatement) reads both account types
      // and both anchors once, and verifies four distinct signatures.
      if(qbft)expect(reads).toMatchObject({getAttestation:2,isContentRevoked:2,isValid:2,
        getBytes32Property:2,isValidSignature:4,isCustodian:2});
      expect(result.freshUntil).toBe(at+20);
      expect(result.leafDigest).toBe(credentialDigestOf(granted));
    }
  }
  if(qbft){
    let rechecks=0,issued=0,t=at;
    const source:GrantStatus={
      async read(q){issued++;return status.read(q);},
      async recheck(pair){
        rechecks++;
        expect(pair.map(r=>r.record.query.at)).toEqual([at,at]);
        expect(pair.map(r=>r.record.status)).toEqual(['valid','valid']);
        return mode!=='changed';
      },
    };
    let checks=0;
    const fast={...commons,async sameLiveHead(){checks++;return true;}};
    const live=createIssuerTrust(configured,core,source,{...options(client),commons:fast,now:()=>t,recent:new RecentEndorsements()});
    const resolve=()=>live.resolveProtectedRole('EmailVerified',{...query,now:t});
    mode='active';observations=0;
    const original=await resolve();
    expect(original).toMatchObject({decision:'match',freshUntil:at+20});
    // Inside the signed freshness the decision for that final block is kept.
    // Nothing is read again: a final block and signed records cannot change.
    t=at+1;
    reads={};observations=0;looks=0;
    expect(await resolve()).toMatchObject({decision:'match',checkedAt:t,freshUntil:at+20,leafDigest:original.decision==='match'&&original.leafDigest});
    expect(reads).toEqual({});
    expect([observations,looks,issued]).toEqual([0,0,2]);
    // The head moving on does not disturb a final block.
    mode='advanced';
    expect(await resolve()).toMatchObject({decision:'match',checkedAt:t});
    expect(issued).toBe(2);
    mode='active';
    // A kept decision belongs to its own pins. Other pins read for themselves.
    const kept=new RecentEndorsements();
    const ahead:Promise<unknown>[]=[];
    const reader=createIssuerTrust(configured,core,source,{...options(client),commons:fast,now:()=>t,recent:kept,background:w=>ahead.push(w)});
    t=at;
    expect((await reader.resolveProtectedRole('EmailVerified',{...query,now:t})).decision).toBe('match');
    expect([issued,ahead.length]).toEqual([4,0]);
    // Close to the end of the kept decision a reused answer starts one read
    // ahead. Its records replace the kept ones only when the read succeeds.
    t=at+1;
    expect((await reader.resolveProtectedRole('EmailVerified',{...query,now:t})).decision).toBe('match');
    expect(ahead.length).toBe(1);
    await ahead[0];
    expect(issued).toBe(6);
    // The read ahead kept its own decision, so the next caller reads nothing.
    await Promise.resolve();
    expect((await reader.resolveProtectedRole('EmailVerified',{...query,now:t})).decision).toBe('match');
    expect(issued).toBe(6);
    // In this fixture every kept decision is already near its end, so that answer started another read ahead.
    await Promise.all(ahead);
    expect(ahead.length).toBe(2);
    issued=6;
    // Callers that arrive together share one read.
    const both=new RecentEndorsements();
    const pair=createIssuerTrust(configured,core,source,{...options(client),commons:fast,now:()=>t,recent:both});
    const answers=await Promise.all([1,2,3].map(()=>pair.resolveProtectedRole('EmailVerified',{...query,now:t})));
    expect(answers.map(a=>a.decision)).toEqual(['match','match','match']);
    expect(issued).toBe(8);
    issued=4;t=at+1;
    // Too close to the signed deadline, the authority is asked again and its new answer rules.
    t=at+6;
    const fresh=source.read;
    source.read=async q=>{mode='suspended';return fresh(q);};
    expect((await resolve()).decision).not.toBe('match');
    expect(issued).toBeGreaterThan(4);
    mode='unavailable';t=at+20;
    source.read=async()=>null;
    expect((await resolve()).decision).toBe('indeterminate');
    expect([rechecks,checks]).toEqual([0,0]);
  }
  expect(mismatched).toBe(false);
});

it('resolves both enrolled facets together on one canonical state, with separate grant and reader decisions',async()=>{
  const privacy=await load('privacy-credentials'),attestations=await load('attestations'),trust=await load('issuer-trust');
  const core:FacetCore={...privacy,...attestations,readAgentType:trust.readAgentType};
  const enrollment:Enrolled={did:'did:web:mail.example.invalid:a:'+issuerAddress,facets:[]};
  const rows=new Map<Hex,Record<string,unknown>>(),signatures=new Map<Hex,Hex>();
  for(const suite of ['es256-vc-jose','es256-sd-jwt'] as const){
    const keyId='issuer-key:'+suite.slice(6)+':email-verified-v1';
    const facet={type:'IssuerKeyFacetV1' as const,subjectAgent:issuerAddress,suite,keyId,credentialTypes:[definition.id],
      publicKeyJwk:{...testCustodian().jwk,kty:'EC' as const,crv:'P-256' as const},
      validFrom:new Date(1000*(at-1)).toISOString(),validUntil:new Date(1000*(at+10)).toISOString()};
    const facetHash=await privacy.computeFacetHash(facet);
    const credentialHash=('0x'+facetHash.slice(7)) as Hex;
    const fields={credentialHash,subject:issuerAddress,issuer:issuerAddress,party2:zeroAddress,refUID:zeroHash,
      credentialType:keccak256(toBytes('issuer-key-facet')),schemaId:keccak256(toBytes('ap.issuer-key-facet.v1'))};
    const attestation=core.computeAttestationUid({...fields,salt:BigInt(credentialHash)});
    const signature=word(rows.size+1,65);
    signatures.set(credentialHash,signature);
    rows.set(attestation,{...fields,uid:attestation,bilateralConsentRef:zeroHash,offchainCredentialStatusList:zeroHash,
      epochBucket:1n,revocationEpochBucket:0n});
    enrollment.facets.push({suite,attestation,akcsKeyId:crypto.randomUUID(),document:{facet,facetHash,signature}});
  }
  let mode='ok',count=0;
  const {did,facets}=enrollment;
  const {keyId}=facets[0]!.document.facet;
  const context={issuerDid:did,issuerAddress,kid:did+'#'+keyId};
  const watched:unknown[]=[];
  type Selector={blockNumber?:bigint;blockHash?:Hex;requireCanonical?:boolean};
  const client={
    async getChainId(){return profile.chainId;},
    async getBlockNumber(){return BigInt(checkpoint.height);},
    async getBlock(args:{blockNumber:bigint}){
      if(args.blockNumber===0n)return {hash:profile.genesisHash};
      if(args.blockNumber!==BigInt(checkpoint.height))throw Error('unapproved block');
      return {number:args.blockNumber,hash:checkpoint.hash,timestamp:BigInt(checkpoint.timestamp),
        stateRoot:mode==='movement'&&count===2?word(101):checkpoint.stateRoot};
    },
    async getCode(s:Selector){watched.push(s);return '0x6080';},
    async readContract(s:Selector & {address:Hex;args:Hex[];functionName:string}){
      watched.push(s);
      switch(s.functionName){
        case 'isAccountFromFactory':return mode!=='substitution';
        case 'isCustodian':return s.args[0]===commonsPins.issuerCustodian;
        case 'custodianCount':return 1n;
        case 'passkeyCount':case 'custodyEpoch':return 0n;
        case 'getBytes32Property':return keccak256(toBytes('service'));
        case 'isValidSignature':return s.address===issuerAddress&&signatures.get(s.args[0]!)===s.args[1]&&mode!=='signature'?'0x1626ba7e':'0xffffffff';
        case 'getAttestation':{
          const row=rows.get(s.args[0]!);
          return mode==='alias'?{...row,uid:word(29)}:row;
        }
        case 'isValid':return mode!=='invalid'||s.args[0]!==facets[1]!.attestation;
        case 'isContentRevoked':return mode==='revoked';
        default:throw Error('unapproved operation');
      }
    },
  };
  let ticks=0;
  const options={client:client as unknown as Client,commons:{async verifiedHead(){count++;return mode==='missing'?null:checkpoint;}},
    now:()=>mode==='expired'&&(count===2||++ticks>1)?at+10:at};
  const live=createFacetReader(commonsPins,enrollment,core,options);
  ticks=0;
  expect(await live.resolveFacet(keyId,{...context,kid:'mismatch'})).toEqual({ok:false,reason:'issuer_key_unresolved'});
  expect(count).toBe(0);
  expect(await live.liveness()).toEqual(facets.map(f=>({keyId:f.document.facet.keyId,live:true,facet:f.document.facet})));
  expect(count).toBe(2);
  expect(await live.resolveFacet(keyId,context)).toEqual({ok:true,facet:facets[0]!.document.facet});
  // Publication rechecks compare the current signed tip only. The two
  // actual facets still come from the full enrollment check at each end.
  const headers={
    chainId:async()=>numberToHex(profile.chainId),
    height:async()=>numberToHex(checkpoint.height),
    header:async(n:number)=>n===0?genesis:checkpointHeader,
  };
  const publish=createFacetReader(commonsPins,enrollment,core,{...options,headers});
  const view=await publish.publicationView();
  expect(view).toEqual({checked:facets.map(f=>({keyId:f.document.facet.keyId,live:true,facet:f.document.facet})),
    point:checkpoint,freshUntil:at+10});
  const before=watched.length;
  expect(await publish.samePublicationHead(view.point)).toBe(true);
  expect(watched).toHaveLength(before);
  for(const patch of [{epoch:'another'},{height:checkpoint.height+1},{timestamp:at},
    {stateRoot:word(5)},{hash:word(6)},{override:true}]){
    expect(await publish.samePublicationHead({...view.point,...patch})).toBe(false);
  }
  // The chain moving past the point does not disturb a final block.
  const advanced=createFacetReader(commonsPins,enrollment,core,{...options,headers:{...headers,height:async()=>numberToHex(checkpoint.height+7)}});
  expect(await advanced.samePublicationHead(view.point)).toBe(true);
  for(const bad of [
    {chainId:async()=>'0x1'},{height:async()=>numberToHex(checkpoint.height-1)},{height:async()=>'latest'},
    {header:async()=>checkpointHeader},{header:async()=>genesis},
    {header:async(n:number)=>n===0?genesis:{...checkpointHeader,stateRoot:word(5)}},
    {height:async()=>{throw Error('no RPC');}},
  ]){
    const altered=createFacetReader(commonsPins,enrollment,core,{...options,headers:{...headers,...bad}});
    expect(await altered.samePublicationHead(view.point)).toBe(false);
  }
  for(const now of [()=>at+10,()=>at+300]){
    const expired=createFacetReader(commonsPins,enrollment,core,{...options,headers,now});
    expect(await expired.samePublicationHead(view.point)).toBe(false);
  }
  mode='revoked';
  await expect(publish.publicationView()).rejects.toThrow('issuer_facets_unavailable');
  for(const scenario of ['missing','signature','invalid','alias','revoked','expired','substitution']){
    count=0;mode=scenario;
    expect((await live.resolveFacet(keyId,context)).ok,mode).toBe(false);
  }
  expect(watched.length).toBeGreaterThan(20);
  for(const read of watched){
    expect(read).toMatchObject({blockHash:checkpoint.hash,requireCanonical:true});
    expect(read).not.toHaveProperty('blockNumber');
  }
  // Only a completed, verified forward transition permits a fresh
  // public read. Keep holder resolution and bounded publication strict.
  const next={...checkpoint,height:checkpoint.height+1,timestamp:checkpoint.timestamp+1,
    hash:word(101),stateRoot:word(102)};
  const later={...next,height:next.height+1,timestamp:next.timestamp+1,hash:word(103)};
  const sequence=(points:typeof checkpoint[])=>{
    count=0;mode='ok';
    let tip=checkpoint;
    const gateway={...client,
      getBlockNumber:async()=>BigInt(tip.height),
      async getBlock({blockNumber:n}:{blockNumber:bigint}){
        if(n===0n)return {hash:profile.genesisHash};
        if(n!==BigInt(tip.height))throw Error('unknown height');
        return {number:n,hash:tip.hash,stateRoot:tip.stateRoot,timestamp:BigInt(tip.timestamp)};
      },
    };
    return createFacetReader(commonsPins,enrollment,core,{...options,client:gateway as unknown as Client,
      commons:{async verifiedHead(){tip=points[count++]!;return tip;}}});
  };
  watched.length=0;
  expect((await sequence([checkpoint,next,next,next]).liveness()).length).toBe(2);
  expect(count).toBe(4);
  for(const blockHash of [checkpoint.hash,next.hash])
    expect(watched.filter(read=>(read as Selector).blockHash===blockHash)).toHaveLength(watched.length/2);
  await expect(sequence([checkpoint,next,next,later]).liveness()).rejects.toThrow();
  expect(count).toBe(4);
  await expect(sequence([checkpoint,next,checkpoint]).liveness()).rejects.toThrow();
  expect(count).toBe(3);
  // A publication view asks for the verified head once and then holds its
  // block. A gateway that no longer serves that block at its height ends it.
  expect((await sequence([checkpoint]).publicationView()).point).toEqual(checkpoint);
  expect(count).toBe(1);
  expect((await sequence([checkpoint]).resolveFacet(keyId,context)).ok).toBe(true);
  expect(count).toBe(1);
  // Repeated key resolution inside the view's freshness reads once. Callers
  // that arrive together share that read. Past the margin it reads again.
  {
    let heads=0,time=at;
    const recent={};
    const kept=createFacetReader(commonsPins,enrollment,core,{...options,recent,now:()=>time,
      commons:{async verifiedHead(){heads++;return checkpoint;}}});
    const both=await Promise.all([kept.resolveFacet(keyId,context),kept.resolveFacet(keyId,context)]);
    expect(both.map(r=>r.ok)).toEqual([true,true]);
    expect(heads).toBe(1);
    expect((await kept.resolveFacet(keyId,context)).ok).toBe(true);
    expect(heads).toBe(1);
    // The publisher's own view is never the kept one.
    await kept.publicationView();
    expect(heads).toBe(2);
    time=at+5;
    expect((await kept.resolveFacet(keyId,context)).ok).toBe(true);
    expect(heads).toBe(3);
  }
  let served=0;
  const lost=createFacetReader(commonsPins,enrollment,core,{...options,commons:{async verifiedHead(){return checkpoint;}},
    client:{...client,async getBlock(q:{blockNumber:bigint}){
      const block=await (client as unknown as Client).getBlock(q as never) as {hash:Hex};
      return q.blockNumber===0n||served++===0?block:{...block,hash:word(77)};
    }} as unknown as Client});
  await expect(lost.publicationView()).rejects.toThrow();
  expect(served).toBe(2);
  for(const fail of ['signature','invalid','alias','revoked','expired','substitution']){
    const reader=sequence([checkpoint,next,next,next]);
    mode=fail;
    await expect(reader.liveness()).rejects.toThrow();
    expect(count).toBeLessThanOrEqual(2);
  }
  mode='ok';
  const tampered=structuredClone(enrollment);
  tampered.facets[1]!.document.facet.publicKeyJwk=facets[0]!.document.facet.publicKeyJwk;
  expect(()=>createFacetReader(commonsPins,tampered,core,options)).toThrow();
  tampered.facets[1]!.document.facet.publicKeyJwk=testCustodian().jwk as typeof tampered.facets[1]['document']['facet']['publicKeyJwk'];
  await expect(createFacetReader(commonsPins,tampered,core,options).liveness()).rejects.toThrow();
});

// Spec 465 §4. The naming issuer's second type has its own pins: its own
// definition, grant pair and root digest, for the same issuer and root.
function stationPins(station:typeof nameStation|typeof memberStation,name:'names'|'member') {
  const origin='https://names.example.invalid';
  const resources=stationResources(station,origin);
  const scope={...resources.pins,assurance:station.assurance,purpose:station.purpose,frameworkDigest:word(5),
    audience:word(6,20),selectors:[...station.selectors],maxRetentionSeconds:0 as const,onwardSharing:false as const};
  const authority={type:'ProtectedRoleGrantV1',role:'accreditor',subject:root,authority:root,
    validFrom:at-120,validUntil:at+3600,parentDigest:null,remainingDepth:1,childRoles:['issuer'],...scope};
  const rootDigest=credentialDigestOf(authority);
  const granted={...authority,role:'issuer',subject:issuer,remainingDepth:0,childRoles:[],parentDigest:rootDigest};
  const pins:Pins={...setup,station:name,rootDigest,resourceOrigin:origin,resourceDigest:credentialDigestOf(resources.descriptor),
    links:[authority,granted].map((grant,i)=>({grant,signature:word(40+i,65),uid:word(50+i)}))};
  // The profile the issuing Worker holds, and the query the issuer state machine builds from it.
  const profile={account:issuer,rootDigest,frameworkDigest:scope.frameworkDigest,pins:resources.pins} as IssuerProfile;
  return {pins,resources,profile,query:issuerQuery(station.type,profile,scope.audience,at)};
}

it('answers for the member type under its own pins and for no other type',async()=>{
  const names=stationPins(nameStation,'names'),member=stationPins(memberStation,'member');
  // No chain is reachable. A question that passes the pins is undecided, and any other is denied.
  const offline=options({getChainId:async()=>chainId,getBlock:async()=>{throw Error('Unknown block');}});
  const trust=(pins:Pins)=>createIssuerTrust(pins,blocked,unavailable,offline);
  expect(await trust(member.pins).resolveProtectedRole('EstateMember',member.query)).toEqual({decision:'indeterminate'});
  expect(await trust(names.pins).resolveProtectedRole('NameRegistered',names.query)).toEqual({decision:'indeterminate'});
  for(const [pins,type,asked] of [
    [member.pins,'NameRegistered',member.query],[member.pins,'EstateMember',names.query],[member.pins,'NameRegistered',names.query],
    [names.pins,'EstateMember',member.query],[names.pins,'EstateMember',names.query],[names.pins,'NameRegistered',member.query],
    [member.pins,'EmailVerified',member.query],[setup,'EstateMember',member.query],[setup,'EstateMember',query],
    [member.pins,'EstateMember',{...member.query,selectors:['estate']}],[member.pins,'EstateMember',{...member.query,purpose:'name.register'}],
    [member.pins,'EstateMember',{...member.query,rootDigest:names.pins.rootDigest}],
  ] as const) expect(await trust(pins).resolveProtectedRole(type,asked as never)).toEqual({decision:'deny'});
  // The two types share the issuer and nothing of the grant.
  expect(member.pins.issuer).toBe(names.pins.issuer);
  expect(member.pins.rootDigest).not.toBe(names.pins.rootDigest);
  expect(credentialDigestOf(member.pins.links[1]!.grant)).not.toBe(credentialDigestOf(names.pins.links[1]!.grant));
  // Pins of one type under the other type's station name, or an unknown station, are refused.
  expect(()=>trust({...member.pins,station:'names'})).toThrow();
  expect(()=>trust({...names.pins,station:'member'})).toThrow();
  expect(()=>trust({...member.pins,station:undefined})).toThrow();
  expect(()=>trust({...member.pins,station:'other' as never})).toThrow();
  expect(()=>trust({...member.pins,resourceDigest:names.pins.resourceDigest})).toThrow();
});

it('checks a member issuance against the member policy with Core, at any time in the credential\'s life',async()=>{
  const vc=await load('verifiable-credentials');
  const core:Core={...blocked,checkIssuanceProfile:vc.checkIssuanceProfile};
  const names=stationPins(nameStation,'names'),member=stationPins(memberStation,'member');
  const {definition,policy,pins}=member.resources;
  expect(definition.id).toBe(memberResources('https://names.example.invalid').definition.id);
  const day=86400;
  const facts=(start:number,life=30*day)=>({typeId:definition.id,issuerKind:'service' as const,subjectKind:'person' as const,
    assurance:policy.assurance,evidence:policy.requiredEvidence.map(kind=>({kind,observedAt:start})),
    suite:'es256-vc-jose' as const,statusMethod:'BitstringStatusListEntry' as const,issuedAt:start,expiresAt:start+life});
  const service=createIssuerTrust(member.pins,core,unavailable,options({}));
  expect(await service.checkIssuanceProfile('EstateMember',pins,facts(at))).toEqual({decision:'match'});
  // An issuance that resumes days later, or an offer read then, is the same observation.
  expect(await service.checkIssuanceProfile('EstateMember',pins,facts(at-20*day))).toEqual({decision:'match'});
  expect(await service.checkIssuanceProfile('EstateMember',pins,facts(at-30*day))).toEqual({decision:'deny'});
  expect(await service.checkIssuanceProfile('EstateMember',pins,facts(at,30*day+1))).toEqual({decision:'deny'});
  expect(await service.checkIssuanceProfile('EstateMember',pins,{...facts(at),assurance:nameStation.assurance})).toEqual({decision:'deny'});
  expect(await service.checkIssuanceProfile('EstateMember',pins,{...facts(at),evidence:[{kind:'estate-attestation',observedAt:at}]})).toEqual({decision:'deny'});
  expect(await service.checkIssuanceProfile('EstateMember',names.resources.pins,facts(at))).toEqual({decision:'deny'});
  expect(await service.checkIssuanceProfile('NameRegistered',pins,facts(at))).toEqual({decision:'deny'});
  // The naming pins answer for names exactly as before and never for a member.
  const naming=createIssuerTrust(names.pins,core,unavailable,options({}));
  const n=names.resources;
  const nameFacts={...facts(at,day),typeId:n.definition.id,assurance:n.policy.assurance,
    evidence:n.policy.requiredEvidence.map(kind=>({kind,observedAt:at}))};
  expect(await naming.checkIssuanceProfile('NameRegistered',n.pins,nameFacts)).toEqual({decision:'match'});
  expect(await naming.checkIssuanceProfile('EstateMember',n.pins,nameFacts)).toEqual({decision:'deny'});
  expect(await naming.checkIssuanceProfile('EstateMember',pins,facts(at))).toEqual({decision:'deny'});
});

it('accepts a naming key facet that lists the name type alone or both of the issuer\'s types',async()=>{
  const privacy=await load('privacy-credentials'),attestations=await load('attestations'),trust=await load('issuer-trust');
  const core:FacetCore={...privacy,...attestations,readAgentType:trust.readAgentType};
  const names=stationPins(nameStation,'names'),member=stationPins(memberStation,'member');
  const commons=(pins:Pins):Pins=>({...pins,genesis:profile.genesisHash,finality:profile.finality,
    deploymentEpoch:profile.deploymentEpoch,rpc:profile.rpc,factory:profile.factory,
    agentProfileResolver:profile.agentProfileResolver,attestationRegistry:profile.attestationRegistry});
  const [name,joined]=[names.resources.definition.id,member.resources.definition.id];
  const enrolled=(types:string[][]):Enrolled=>({did:'did:web:names.example.invalid:a:'+issuerAddress,
    facets:(['es256-vc-jose','es256-sd-jwt'] as const).map((suite,i)=>({suite,attestation:word(60+i),akcsKeyId:crypto.randomUUID(),
      document:{facetHash:'sha256:'+'a'.repeat(64),signature:word(70+i,65),facet:{type:'IssuerKeyFacetV1' as const,subjectAgent:issuerAddress,suite,
        keyId:nameStation.facetKeys[suite],credentialTypes:types[i]!,publicKeyJwk:{...testCustodian().jwk,kty:'EC' as const,crv:'P-256' as const},
        validFrom:new Date(1000*(at-1)).toISOString()}}}))});
  const open=(pins:Pins,types:string[][])=>()=>createFacetReader(commons(pins),enrolled(types),core,
    {commons:{verifiedHead:async()=>checkpoint},client:{} as Client,now:()=>at});
  expect(open(names.pins,[[name],[name]])).not.toThrow();
  expect(open(names.pins,[[name,joined],[name,joined]])).not.toThrow();
  expect(open(names.pins,[[joined,name],[name,joined]])).not.toThrow();
  // Never the member type alone, another type, a repeated type, or two facets that disagree.
  for(const types of [[[joined],[joined]],[[name,joined],[name]],[[name],[name,joined]],[[name,name],[name,name]],
    [[name,definition.id],[name,definition.id]],[[name,joined,definition.id],[name,joined,definition.id]],[[],[]]])
    expect(open(names.pins,types)).toThrow();
  // The email station's facets list its one type, as before.
  expect(open(member.pins,[[name,joined],[name,joined]])).not.toThrow();
  expect(open(member.pins,[[name],[name]])).toThrow();
});

it('accepts a status change only when the issuer account does, at a final block, for a short time',async()=>{
  const command:StatusCommand={issuer,actor:issuer,credentialDigest:word(70),policyDigest:word(71),action:'revoke',mandateDigest:word(72),
    evidenceDigest:word(73),reasonRef:word(74),operationId:word(75),expectedRevision:0,at:at-60};
  const good=word(500,65);
  let mode='';
  const asked:string[]=[];
  const client={
    async getChainId(){return chainId;},async getBlockNumber(){return BigInt(checkpoint.height);},
    async getBlock({blockNumber}:{blockNumber:bigint}){return blockNumber===0n?{hash:profile.genesisHash}:
      {number:blockNumber,hash:mode==='forked'?word(67):checkpoint.hash,timestamp:BigInt(checkpoint.timestamp),stateRoot:checkpoint.stateRoot};},
    async getCode(){return '0x6080';},
    async readContract({functionName:f,args,address,...sel}:{functionName:string;args:string[];address:string;blockHash?:Hex}) {
      expect(sel.blockHash).toBe(checkpoint.hash);
      if(f==='isValidSignature'){asked.push(address);return address===issuerAddress&&args[0]===changeHash(command)&&args[1]===good?'0x1626ba7e':'0xffffffff';}
      if(f==='isAccountFromFactory')return true;
      if(f==='isCustodian')return args[0]===(mode==='rotated'?word(99,20):setup.issuerCustodian);
      if(f==='custodianCount')return mode==='shared'?2n:1n;
      if(f==='passkeyCount')return mode==='passkey'?1n:0n;
      return 0n;
    },
  };
  const trust=(now=at)=>createIssuerTrust(commonsPins,blocked,unavailable,{...options(client),now:()=>now,
    commons:{async verifiedHead(){return mode==='unproven'?null:checkpoint;}}});
  const ok=await trust().approvesStatusChange(command,good);
  expect(ok).toEqual({hash:changeHash(command),freshUntil:at+30});
  expect(asked).toEqual([issuerAddress]);
  // Another signature, and any change to what was signed.
  expect(await trust().approvesStatusChange(command,word(501,65))).toBeNull();
  for(const patch of [{action:'suspend' as const},{operationId:word(76)},{expectedRevision:1},{credentialDigest:word(77)}])
    expect(await trust().approvesStatusChange({...command,...patch},good)).toBeNull();
  // Another issuer, a long signature (a contract or a delegate's form), one signed too early or for later.
  expect(await trust().approvesStatusChange({...command,issuer:root,actor:root},good)).toBeNull();
  expect(await trust().approvesStatusChange(command,(good+'00') as Hex)).toBeNull();
  expect(await trust(at-61).approvesStatusChange(command,good)).toBeNull();
  // The account no longer has exactly its one enrolled custodian, or the block is not proved.
  for(mode of ['rotated','shared','passkey','unproven','forked'])expect(await trust().approvesStatusChange(command,good),mode).toBeNull();
  mode='';
  expect(await createIssuerTrust(commonsPins,blocked,unavailable,{...options(client),commons:{async verifiedHead(){return checkpoint;}}})
    .approvesStatusChange({...command,at:at-901},good)).toBeNull();
});
