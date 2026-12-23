import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {expect,it} from 'vitest';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import {zeroAddress,zeroHash,keccak256,toBytes,type Hex} from 'viem';
import {emailResources} from '../src/email-resources.js';
import {createIssuerTrust,type Core,type Pins,type Client,type GrantStatus} from '../src/issuer-trust.js';
import type {Services} from '../src/worker.js';

const at=1798027200,chainId=3431798;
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

it('never substitutes the latest block for unavailable finality',async()=>{
  const tags:string[]=[];
  const service=createIssuerTrust(setup,blocked,unavailable,options({
    getChainId:async()=>chainId,getBlock:async({blockTag}:{blockTag:string})=>{
      if(!blockTag)return {hash:setup.genesis};
      tags.push(blockTag);throw Error('Unknown block');
    }}));
  expect(await service.resolveProtectedRole('EmailVerified',query)).toEqual({decision:'indeterminate'});
  expect(tags).toEqual(['finalized']);
});

// The product lock may predate either new Core export. The integration suite
// explicitly takes the built Core checkout, like packages/federated-email/test.
const checkout=process.env.AP_ISSUER_CORE;
it.runIf(!!checkout)('uses both real Core checks and authenticates the current role at one block',async()=>{
  const load=(pkg:string)=>import(pathToFileURL(resolve(checkout!,'packages',pkg,'dist/index.js')).href);
  const vc=await load('verifiable-credentials'),trust=await load('issuer-trust');
  const core:Core={protectedRoleAnchor:trust.protectedRoleAnchor,readAgentType:trust.readAgentType,resolveProtectedRole:trust.resolveProtectedRole,
    checkIssuanceProfile:vc.checkIssuanceProfile};
  const approved=new Map<string,string>();
  const rows=new Map();
  for(const link of setup.links) {
    const {digest,fields}=trust.protectedRoleAnchor(link.grant,setup.attestationRegistry);
    approved.set(digest,link.signature);
    rows.set(link.uid,{...fields,uid:link.uid,refUID:zeroHash,party2:zeroAddress,bilateralConsentRef:zeroHash,
      epochBucket:1n,revocationEpochBucket:0n});
  }
  let mode='active';
  let prior:Parameters<GrantStatus['read']>[0]|undefined;
  let mismatched=false;
  const checkBlock=(v:bigint)=>{if(v!==42n)mismatched=true;};
  // Controlled RPC responses only. No signer or private key is used.
  const client={
    async getChainId(){return chainId;},
    async getBlock({blockTag,blockNumber}:{blockTag?:string;blockNumber?:bigint}){
      if(blockNumber===0n)return {hash:mode==='genesis'?word(700):setup.genesis};
      if(blockTag!=='finalized')checkBlock(blockNumber!);
      return {hash:mode==='moved'&&blockNumber===42n?word(82):word(81),number:42n,timestamp:BigInt(at-(mode==='old'?301:4))};
    },
    async getCode({blockNumber}:{blockNumber:bigint}){checkBlock(blockNumber);return '0x6080';},
    async readContract({functionName:f,args,blockNumber,address}:{
      functionName:string;args:string[];blockNumber:bigint;address:string}){
      checkBlock(blockNumber);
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
    if(mode==='unavailable')throw Error('unavailable');
    const record={query:mode==='replay'?prior!:q,revision:word(500),sequence:5,
      freshUntil:at+(mode==='stale'?0:20),status:mode==='suspended'?'suspended' as const:'valid' as const};
    prior=q;
    const signature=word(400,65);
    approved.set(credentialDigestOf(record),signature);
    return {record,signature:mode==='forged'?word(401,65):signature};
  }};
  const service:Services['TRUST']=createIssuerTrust(setup,core,status,options(client));
  expect(await service.checkIssuanceProfile('EmailVerified',pins,facts)).toEqual({decision:'match'});
  for(const patch of [{evidence:[facts.evidence[0]!,facts.evidence[0]!]},{expiresAt:at+86401},{assurance:'local'}])
    expect(await service.checkIssuanceProfile('EmailVerified',pins,{...facts,...patch})).toEqual({decision:'deny'});
  for(const [condition,decision] of Object.entries({
    active:'match',revoked:'deny',org:'deny',suspended:'deny',invalid:'deny',foreign:'deny',signature:'deny',
    forged:'indeterminate',stale:'indeterminate',moved:'indeterminate',old:'indeterminate',genesis:'indeterminate',
    replay:'indeterminate',unavailable:'indeterminate',reinstated:'match',
  })) {
    mode=condition;
    const result=await service.resolveProtectedRole('EmailVerified',query);
    expect(result.decision,condition).toBe(decision);
    if(result.decision==='match') {
      expect(result.freshUntil).toBe(at+20);
      expect(result.leafDigest).toBe(credentialDigestOf(granted));
    }
  }
  expect(mismatched).toBe(false);
});
