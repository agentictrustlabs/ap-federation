// Candidate-package compatibility test only. The developer selects two local
// source roots explicitly. No address or key from a real installation is read.
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { at, fixture, hex } from './fixture.js';
import type { Claim, GrantQuery, IssuerProfile, Registration } from '../src/index.js';

export async function coreFixture(coreRoot:string,studioRoot:string) {
  const load = (root:string,path:string) => import(pathToFileURL(resolve(root,path)).href);
  const vc = await load(coreRoot,'packages/verifiable-credentials/dist/index.js');
  const trust = await load(coreRoot,'packages/issuer-trust/dist/index.js');
  const naming = await load(coreRoot,'packages/agent-naming/src/index.ts');
  const att = await load(coreRoot,'packages/attestations/dist/index.js');
  const { World, agent, caip, COMMONS } = await load(coreRoot,'packages/issuer-trust/test/unit/world.ts');
  const { profileVector, exampleContext } = await load(studioRoot,'packages/estate-builder/credential-profiles.mjs');
  const viem = createRequire(resolve(coreRoot,'packages/agent-naming/package.json'))('viem');
  const { zeroAddress, zeroHash, encodeAbiParameters, encodeEventTopics } = viem;
  const controls = { granted:true, current:true, bound:true };
  const world = new World();
  const root = world.register(agent(),'org');
  const chain = world.chains.get(COMMONS);
  const grants = new Map();
  const start = Math.floor(at/1000);
  const audience = hex('8',40);

  async function anchor(grant:object) {
    const { fields,digest } = trust.protectedRoleAnchor(grant, chain.reader().attestationRegistry);
    const signature = await root.owner.sign({hash:digest});
    const uid = att.computeAttestationUid({...fields,party2:zeroAddress,refUID:zeroHash,salt:1n});
    chain.rows.set(uid,{...fields,uid,refUID:zeroHash,party2:zeroAddress,bilateralConsentRef:zeroHash,
      epochBucket:1n,revocationEpochBucket:0n});
    return {grant,signature,uid};
  }
  async function configure(type:Claim,profile:IssuerProfile) {
    const target = world.register(agent(),'service');
    const vector = profileVector(type);
    const email = type==='EmailVerified';
    profile.account=caip(COMMONS,target);
    profile.did=profile.did.replace(/0x[a-f0-9]{40}$/,target.address);
    profile.pins=vector.pins;
    profile.typeId=vector.definition.id;
    profile.context={...exampleContext(),holder:'https://catalog.example.invalid/credentials/terms/v1#holder'};
    const first={ type:'ProtectedRoleGrantV1',role:'accreditor',parentDigest:null,authority:caip(COMMONS,root),
      subject:caip(COMMONS,root),childRoles:['issuer'],remainingDepth:1,validFrom:start-10,validUntil:start+7200,
      ...profile.pins,frameworkDigest:profile.frameworkDigest, assurance:vector.policy.assurance,
      purpose:email?'email.connect':'name.register',audience,selectors:email?['mailboxVerified']:['name','epoch'],
      maxRetentionSeconds:0,onwardSharing:false };
    profile.rootDigest=vc.credentialDigestOf(first);
    const last={...first,role:'issuer',childRoles:[],remainingDepth:0,parentDigest:profile.rootDigest,subject:profile.account};
    grants.set(type,[await anchor(first),await anchor(last)]);
  }
  function resolveProtectedRole(type:Claim,query:GrantQuery) {
    const fresh={checkedAt:query.now, freshUntil:query.now+60};
    return trust.resolveProtectedRole(query,grants.get(type),{
      finalized:async (id:number)=>id===COMMONS ? {...fresh,reader:chain.reader(),blockHash:hex('1')} : null,
      facet:async ()=>({...fresh,decision:'authorized'}),
      status:async (binding:object)=>({...fresh,...binding,status:controls.granted?'valid':'suspended'}),
    });
  }

  const registration:Registration = {name:'sample.me',chainId:COMMONS,owner:hex('6',40),registry:hex('3',40),
    blockNumber:11n,blockHash:hex('b'),transactionHash:hex('c'),logIndex:1,epoch:0n};
  const log = {...registration, address:registration.registry,removed:false,
    topics:encodeEventTopics({abi:naming.agentNameRegistryAbi,eventName:'NameRegistered',
      args:{node:naming.namehash('sample.me'),parent:naming.namehash('me')}}),
    data:encodeAbiParameters([{type:'string'},{type:'address'},{type:'address'},{type:'uint64'}],
      ['sample',registration.owner,zeroAddress,0n])};
  function verifyNameRegistration(evidence:Registration,subject:{chainId:number;account:string},nowSeconds:number) {
    return naming.verifyNameRegistration(evidence,{
      subject,chainId:COMMONS,registry:registration.registry,nowSeconds,maxFinalityLagSeconds:60,
      verifyBinding:async ()=>controls.bound && subject.chainId===44 && subject.account===hex('7',40)?hex('5'):null,
      client:{
        getChainId:async ()=>COMMONS,
        getBlock:async ({blockNumber}:{blockNumber:bigint})=>blockNumber===11n ?
          {number:11n,hash:registration.blockHash} : {number:12n,hash:hex('d'),timestamp:BigInt(nowSeconds-1)},
        getTransactionReceipt:async ()=>({...registration,status:'success',logs:[log]}),
        async readContract({functionName,blockNumber}:{functionName:string;blockNumber:bigint}){
          if(functionName==='registeredAt' || functionName==='expiry') return 0n;
          if(functionName==='owner') return !controls.current && blockNumber===12n ? hex('4',40) : registration.owner;
          if(functionName==='recordState') return [blockNumber!==10n,0n];
          throw Error('unavailable');
        },
      },
    });
  }
  const f=await fixture({
    registration,configure,
    core:{...vc,resolveProtectedRole, verifyNameRegistration,
      checkIssuanceProfile(type:Claim,pins:object,facts:object) {
        const vector=profileVector(type);
        return vc.checkIssuanceProfile(vector.definition,vector.policy,pins,facts);
      },
    },
  });
  const profiles=f.config.profiles;
  const facet=(p:IssuerProfile)=>({subjectAgent:p.account.split(':')[2],keyId:p.keyId,
    suite:'es256-vc-jose',publicKeyJwk:p.publicKeyJwk,credentialTypes:[p.typeId]});
  const readers={
    resolveProtectedRole,
    async resolveFacet(keyId:string,{issuerDid}:{issuerDid:string}) {
      const p=Object.values(profiles).find(p=>p.did===issuerDid && p.keyId===keyId);
      return p?{ok:true,facet:facet(p)}:{ok:false,reason:'issuer_key_unresolved'};
    },
    async verifyOwner({subject,name,operationId,epoch,nowSeconds}:
      {subject:string;name:string;operationId:string;epoch:number;nowSeconds:number}) {
      if (subject!==f.purchase.subject || name!==registration.name || operationId!==f.purchase.operationId) return false;
      const result=await verifyNameRegistration(registration,{chainId:44,account:hex('7',40)},nowSeconds);
      return result.ok && result.epoch===BigInt(epoch);
    },
    async fetchStatusList(url:string) {
      const p=Object.values(profiles).find(p=>p.revocationList===url || p.suspensionList===url);
      if (!p) throw Error('wrong_origin');
      const vault=p===profiles.EmailVerified?f.mail:f.names;
      if(vault.state.status==='unknown') throw Error('unavailable');
      const purpose=p.revocationList===url?'revocation':'suspension';
      const bits=vc.createStatusBitstring();
      for(const [key,row] of vault.rows) {
        if (!key.startsWith('credential.status:')) continue;
        if(vault.state.status===(purpose==='suspension'?'suspended':'revoked'))
          vc.setStatusBit(bits,(row as {slots:{index:number}[]}).slots[0]!.index,true);
      }
      // Publish within the same whole-second window as the signed revision.
      const second=Math.floor(f.state.time/1000)*1000;
      const value=vc.buildStatusListCredential({issuerDid:p.did,listId:url,purpose,
        validFrom:new Date(second-1000).toISOString(),validUntil:new Date(second+60_000).toISOString(),
        encodedList:await vc.encodeStatusList(bits)});
      const grant={audience:'test-list',evidenceToken:'test-only'};
      return vc.issueVcJwt(value,{facet:facet(p),signer:{alg:'ES256',sign:(bytes:Uint8Array)=>
        f.config.custody.signCredential(p.account,p.keyId,bytes,grant)}});
    },
  };
  return {...f,readers,controls,vc};
}
