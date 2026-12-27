// Private operator implementation of the two TRUST methods consumed by
// worker.ts. The issuer never selects a chain, grant bundle or status service.
import {createPublicClient,http,parseAbi,type Address,type Hex} from 'viem';
import {classifiedIsValidSig} from '../../../scripts/lib/authority-checks.mjs';
import {readAttestation,isAttestationValid,isAttestationContentRevoked,contentIdOfAttestation} from '@agenticprimitives/attestations';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import type {GrantQuery,Grant,IssuerCore} from '@ap-federation/federated-email';
import {stationResources} from './email-resources.js';
import {emailStation,nameStation} from './stations.js';
import {memberStation} from './member-station.js';
import {profile,requireFresh,type Checkpoint,type CommonsFinality} from './commons-qbft.js';
import {commonsClient} from './commons-reader.js';
import {changeHash,changeSignedForSeconds,statusCommand,type ChangeApprover} from './status-change.js';

type Trust = Pick<IssuerCore,'resolveProtectedRole'|'checkIssuanceProfile'>;
type Verdict = Awaited<ReturnType<Trust['resolveProtectedRole']>>;
type Profile = Parameters<Trust['checkIssuanceProfile']>;
type Resources = ReturnType<typeof stationResources>;
type Block = {number:bigint;hash:Hex;timestamp:bigint;stateRoot:Hex};
type Binding = {authority:string;grantDigest:Hex;statusRef:Hex};
type Challenge = Binding & {type:string;nonce:string;at:number;blockHash:Hex};
type Status = {query:Challenge;revision:Hex;sequence:number;freshUntil:number;status:'valid'|'revoked'|'suspended'};
type SignedStatus={record:Status;signature:Hex};
export interface GrantStatus {
  read(query:Challenge):Promise<SignedStatus|null>;
  recheck?(pair:SignedStatus[]):Promise<boolean>;
}
// One decision per finalized block. A decision is a function of three things
// only: the operator's pins, the state of ONE block that the private verifier
// proved final, and two status records the standing authority signed for that
// block, each with its own signed freshness. None of the three can change, so
// reading them again gives the same answer. The decision is therefore kept
// for that block and reused inside the signed freshness, less a margin for the
// caller's own work, and never past it. A suspension or revocation is seen
// when the signed freshness ends, which is at most 60 seconds.
// Kept here: public records, a block checkpoint and the public decision path.
// Never a session, client, credential or anything a caller sent.
export const endorsementMargin=15;
/** Start a new read this long before the kept decision stops being usable. */
export const refreshAhead=20;
// A read-ahead that reached no decision is not started again for this long.
// Started again at every tick, refused reads spent the status signer's request limit.
export const aheadWaitMs=12_000;
export interface Decided {leafDigest:Hex;path:{role:string;subject:string}[]}
export class RecentEndorsements {
  #pair?:{scope:Hex;until:number;records:SignedStatus[];point:Checkpoint;decided?:Decided};
  /** The one read in flight for this isolate, so that callers share it. */
  reading?:Promise<unknown>;
  /** When the last read-ahead reached no decision, in milliseconds. */
  aheadFailed?:number;
  #live(scope:Hex,when:number,now:()=>number){
    const p=this.#pair;
    if(p&&p.scope===scope&&p.until>now()+endorsementMargin&&p.records.every(({record})=>record.query.at<=when))return p;
  }
  remember(scope:Hex,records:SignedStatus[],point?:Checkpoint,decided?:Decided){
    const [a,b]=records.map(r=>r.record);
    if(!point||point.hash!==a?.query.blockHash||records.length!==2||!a||!b||a.status!=='valid'||b.status!=='valid'||
      a.query.nonce===b.query.nonce||a.query.grantDigest===b.query.grantDigest||
      a.query.at!==b.query.at||a.query.blockHash!==b.query.blockHash||
      a.sequence!==b.sequence||a.revision!==b.revision)return;
    this.#pair={scope,point:structuredClone(point),records:structuredClone(records),decided:decided&&structuredClone(decided),
      until:Math.min(a.freshUntil,b.freshUntil,point.timestamp+profile.maxAgeMs/1000)};
  }
  current(scope:Hex,when:number,now:()=>number){
    const p=this.#live(scope,when,now);
    return p&&structuredClone(p);
  }
  forget(){this.#pair=undefined;}
}
type Link={grant:Record<string,unknown>;uid:Hex;signature:Hex};
export interface Pins {
  /** Absent, these are the email station's pins. `names` selects spec 464's.
   * `member` selects the naming issuer's second type (spec 465 §4): the same
   * issuer and root, with its own definition, grant pair and root digest. */
  station?:'names'|'member';
  finality?:'rpc-finalized'|'commons-qbft-v1'; deploymentEpoch?:string;
  rpc:string; chainId:number; genesis:Hex; attestationRegistry:Address; agentProfileResolver:Address;
  factory:Address; root:string; rootCustodian:Address; issuer:string; issuerCustodian:Address;
  audience:Address; rootDigest:Hex; frameworkDigest:Hex; resourceOrigin:string; resourceDigest:Hex;
  links:Link[];
}
export interface Core {
  protectedRoleAnchor(grant:object,registry:Address):{digest:Hex};
  readAgentType(client:unknown,resolver:Address,agent:Address):Promise<{type?:string|null}>;
  checkIssuanceProfile(definition:Resources['definition'],policy:Resources['policy'],pins:Profile[1],facts:Profile[2]):
    {decision:'match'|'deny'};
  resolveProtectedRole(query:GrantQuery,links:Link[],readers:{
    finalized(id:number,at:number):Promise<unknown>;
    facet(proof:{authority:string;authorityBlock:Hex;at:number;digest:Hex;signature:Hex}):Promise<unknown>;
    status(binding:Binding,at:number):Promise<unknown>;
  }):Promise<Verdict>;
}
const accountAbi=parseAbi([
  'function isAccountFromFactory(address) view returns(bool)',
  'function isCustodian(address) view returns(bool)',
  'function custodianCount() view returns(uint256)',
  'function passkeyCount() view returns(uint256)',
  'function custodyEpoch() view returns(uint64)',
]);
const hash=(x:unknown):x is Hex=>typeof x==='string'&&/^0x(?!0{64}$)[0-9a-f]{64}$/.test(x);
const address=(x:unknown):x is Address=>typeof x==='string'&&/^0x(?!0{40}$)[0-9a-f]{40}$/.test(x);
const https=(x:string)=>new URL(x).origin===x && x.startsWith('https://') && !new URL(x).port;
const equal=(a:object,b:object)=>credentialDigestOf(a)===credentialDigestOf(b);
const requireThat=(ok:unknown)=>{if(!ok)throw Error('trust_unavailable');};
const digest=credentialDigestOf;
const clock=()=>Math.floor(Date.now()/1000);
const publicClient=(rpc:string)=>createPublicClient({cacheTime:0,ccipRead:false,transport:http(rpc,{
  retryCount:0,timeout:7000,fetchOptions:{redirect:'manual',credentials:'omit',cache:'no-store'},
})});
export type Client=Pick<ReturnType<typeof publicClient>,'getChainId'|'getBlock'|'getBlockNumber'|'readContract'|'getCode'>;
function agent(account:string,chain:number):Address {
  const parts=account.split(':');
  requireThat(parts.length===3 && parts[0]==='eip155' && parts[1]===String(chain) && address(parts[2]));
  return parts[2] as Address;
}
export function issuerSettings(p:Pins){
  if(p.finality===profile.finality) {
    requireThat(p.rpc===profile.rpc && p.chainId===profile.chainId && p.genesis===profile.genesisHash &&
      p.deploymentEpoch===profile.deploymentEpoch && p.factory===profile.factory &&
      p.attestationRegistry===profile.attestationRegistry && p.agentProfileResolver===profile.agentProfileResolver);
  } else {
    requireThat((p.finality===undefined||p.finality==='rpc-finalized') && p.deploymentEpoch===undefined);
  }
  const root=agent(p.root,p.chainId),issuer=agent(p.issuer,p.chainId);
  const addresses=[root,issuer,p.audience,p.rootCustodian,p.issuerCustodian,p.factory,p.agentProfileResolver,p.attestationRegistry];
  requireThat(https(p.rpc) && https(p.resourceOrigin) && Number.isSafeInteger(p.chainId) && p.chainId>0 &&
    addresses.every(address) && new Set(addresses).size===addresses.length &&
    [p.genesis,p.rootDigest,p.frameworkDigest,p.resourceDigest].every(hash));
  requireThat(p.station===undefined||p.station==='names'||p.station==='member');
  const station=p.station==='member'?memberStation:p.station==='names'?nameStation:emailStation;
  const resources=stationResources(station,p.resourceOrigin);
  requireThat(digest(resources.descriptor)===p.resourceDigest);
  const scope={...resources.pins,frameworkDigest:p.frameworkDigest,assurance:station.assurance,
    purpose:station.purpose,audience:p.audience,selectors:[...station.selectors],maxRetentionSeconds:0,onwardSharing:false};
  const [parent,leaf]=p.links;
  requireThat(p.links.length===2 && parent && leaf && digest(parent.grant)===p.rootDigest);
  const {validFrom,validUntil}=parent!.grant;
  requireThat(typeof validFrom==='number' && typeof validUntil==='number' && validUntil-validFrom<=30*86400);
  const common={...scope,type:'ProtectedRoleGrantV1',validFrom,validUntil,authority:p.root};
  requireThat(equal(parent!.grant,{...common,role:'accreditor',subject:p.root,parentDigest:null,
    childRoles:['issuer'],remainingDepth:1}) && equal(leaf!.grant,{...common,role:'issuer',subject:p.issuer,
      parentDigest:p.rootDigest,childRoles:[],remainingDepth:0}));
  return {root,issuer,resources,station,expected:{...scope,rootDigest:p.rootDigest,subject:p.issuer,role:'issuer'}};
}

export async function finalizedSnapshot(client:Client,p:Pins,query:Pick<GrantQuery,'now'>,now:()=>number,commons?:CommonsFinality,previous?:Checkpoint,
  /** Bind to a verified final block that may no longer be the head. Off for readers that publish the head itself. */
  finalBlock=false) {
  const qbft=p.finality===profile.finality;
  const head=async():Promise<Block>=>{
    if(qbft) {
      // The private verifier checks every successor and both seals. Require
      // our own gateway view to match that exact signed state commitment.
      // A short-lived endorsement supplies only a proposed checkpoint.
      // Check it at both boundaries. No cached head can establish finality.
      if(previous){
        // A carried checkpoint was verified by the private verifier when its
        // endorsements were issued. QBFT blocks are final, so it only has to
        // be fresh and still the block our own gateway serves at that height.
        const number=BigInt(previous.height);
        const b=await client.getBlock({blockNumber:number});
        requireFresh(previous,now());
        requireThat(b.number===number&&b.hash===previous.hash&&b.stateRoot===previous.stateRoot&&
          b.timestamp===BigInt(previous.timestamp));
        return {number,hash:b.hash,timestamp:b.timestamp,stateRoot:b.stateRoot};
      }
      const point=await commons?.verifiedHead();
      if(!point)throw Error('missing_finality');
      requireFresh(point,now());
      const number=BigInt(point.height);
      const [b,height]=await Promise.all([client.getBlock({blockNumber:number}),client.getBlockNumber({cacheTime:0})]);
      requireThat(b.number===number && b.hash===point.hash && b.stateRoot===point.stateRoot &&
        b.timestamp===BigInt(point.timestamp) && (finalBlock ? height>=number : height===number));
      requireFresh(point,now());
      return {number,hash:b.hash,timestamp:b.timestamp,stateRoot:b.stateRoot};
    }
    const b=await client.getBlock({blockTag:'finalized'});
    const at=now();
    requireThat(hash(b.hash) && typeof b.number==='bigint' && b.number>0n && typeof b.timestamp==='bigint' &&
      b.timestamp<=BigInt(at) && b.timestamp+300n>BigInt(at));
    return {number:b.number,hash:b.hash,timestamp:b.timestamp,stateRoot:b.stateRoot};
  };
  const [chain,genesis,block]=await Promise.all([client.getChainId(),client.getBlock({blockNumber:0n}),head()]);
  requireThat(chain===p.chainId && genesis.hash===p.genesis);
  const blockNumber=block.number;
  // Commons supports EIP-1898. Bind even ERC-1271 classification, status
  // signatures and contract calls to the exact canonical block hash.
  const selector=qbft?{blockHash:block.hash,requireCanonical:true as const}:{blockNumber};
  // This map is scoped to a single verified EIP-1898 snapshot, including
  // its canonicality check. No head, status, grant or verdict is cached.
  const calls=new Map<string,Promise<unknown>>();
  function once<T>(key:string,load:()=>Promise<T>):Promise<T> {
    if(!qbft)return load();
    const prior=calls.get(key);
    if(prior)return prior as Promise<T>;
    const value=load();
    calls.set(key,value);
    return value;
  }
  const pinned={
    readContract:(args:object)=>{
      for(const key of ['blockTag','blockNumber','blockHash','requireCanonical','stateOverride','blockOverrides'])
        requireThat(!Object.hasOwn(args,key));
      return once(JSON.stringify(args),()=>client.readContract({...args,...selector} as Parameters<Client['readContract']>[0]));
    },
    getCode:({address}:{address:Address})=>once(address,()=>client.getCode({address,...selector})),
  };
  const isValid=classifiedIsValidSig(pinned as Parameters<typeof classifiedIsValidSig>[0]);
  const verifier={verifyHash:({address,hash,signature}:{address:Address;hash:Hex;signature:Hex})=>isValid(address,hash,signature)};
  const checkedAt=query.now;
  const freshUntil=Math.min(Number(block.timestamp)+300,checkedAt+30);
  const reader={chainId:p.chainId,agentProfileResolver:p.agentProfileResolver,
    attestationRegistry:p.attestationRegistry,client:pinned,verifier};
  const accountMatches=async(id:Address,custodian:Address)=>{
    const account=(functionName:string,args:Address[]=[])=>pinned.readContract({address:id,abi:accountAbi,functionName,args});
    const [made,owned,owners,keys,epoch]=await Promise.all([
      pinned.readContract({address:p.factory,abi:accountAbi,functionName:'isAccountFromFactory',args:[id]}),
      account('isCustodian',[custodian]),account('custodianCount'),account('passkeyCount'),account('custodyEpoch'),
    ]);
    return made===true && owned===true && owners===1n && keys===0n && epoch===0n;
  };
  const point=qbft?{height:Number(blockNumber),timestamp:Number(block.timestamp),stateRoot:block.stateRoot,
    hash:block.hash,epoch:profile.deploymentEpoch}:undefined;
  return {reader,blockHash:block.hash,checkedAt,freshUntil,accountMatches,point,
    async recheck(){
      if(qbft&&finalBlock){
        // The verified block must still be canonical and fresh. The head may have moved on.
        const b=await client.getBlock({blockNumber});
        return now()<Number(block.timestamp)+profile.maxAgeMs/1000 && b.number===blockNumber && b.hash===block.hash &&
          b.stateRoot===block.stateRoot && b.timestamp===block.timestamp;
      }
      const next=await head();
      return next.number===blockNumber && next.hash===block.hash && next.stateRoot===block.stateRoot &&
        next.timestamp===block.timestamp && (qbft || (await client.getBlock({blockNumber})).hash===block.hash);
    }};
}

export function createIssuerTrust(input:Pins,core:Core,status:GrantStatus,
  options:{now?:()=>number;client?:Client;commons?:CommonsFinality;readToken?:string;recent?:RecentEndorsements;
    /** Runs a read after the answer is returned. Without it nothing is read ahead. */
    background?:(work:Promise<unknown>)=>void;
    /** Private fixed stage words and milliseconds for the operator. Never request data. */
    trace?:(stage:string,ms:number,left?:number)=>void}={}):Trust&ChangeApprover {
  const p=structuredClone(input);
  const {root,issuer,resources,expected,station}=issuerSettings(p);
  const now=options.now??clock;
  const qbft=p.finality===profile.finality;
  if(qbft)requireThat(typeof options.commons?.verifiedHead==='function');
  const client=options.client??(qbft?commonsClient(options.readToken):publicClient(p.rpc));
  const once=async(type:Parameters<Trust['resolveProtectedRole']>[0],inputQuery:Parameters<Trust['resolveProtectedRole']>[1],carry:boolean):Promise<Verdict>=>{
      const began=Date.now();
      let step='query';
      const trace=(stage:string,left?:number)=>{try{options.trace?.(stage,Date.now()-began,left);}catch{/* diagnostics never change a verdict */}};
      if(!carry)trace('repeat_from_head');
      try {
        const q=structuredClone(inputQuery);
        const at=now();
        if(type!==station.type|| !Number.isSafeInteger(q.now)||q.now>at || at-q.now>15 ||
          !equal(q,{...expected,now:q.now})) {trace('deny_query');return {decision:'deny'};}
        const recent=qbft?options.recent:undefined;
        const scope=digest(p);
        // One lookup decides both the block and its records, so a pair that
        // reaches its margin mid-read cannot leave an old block without records.
        const kept=carry?recent?.current(scope,q.now,now):undefined;
        if(kept?.decided&&now()>=at){
          trace('decision_reused',kept.until-now());
          return {decision:'match',checkedAt:q.now,leafDigest:kept.decided.leafDigest,path:structuredClone(kept.decided.path),
            freshUntil:Math.min(kept.until,q.now+30,kept.point.timestamp+300)} as Grant;
        }
        const carried=kept?.point;
        step=carried?'snapshot_carried':'snapshot_head';
        const snap=await finalizedSnapshot(client,p,q,now,options.commons,carried,true);
        trace(step);
        step='accounts';
        // Core authenticates links in order. Prefetch only the immutable
        // chain reads for the two operator-pinned links, never a status.
        // Core still checks every proof, in order, against those responses.
        const chain=snap.reader.client;
        const prepare=async(link:Link)=>{
          const target={registry:p.attestationRegistry,uid:link.uid};
          const hash=core.protectedRoleAnchor(link.grant,p.attestationRegistry).digest;
          const [row]=await Promise.all([
            readAttestation(chain,target),isAttestationValid(chain,target),
            snap.reader.verifier.verifyHash({address:root,hash,signature:link.signature}),
          ]);
          if(row)await isAttestationContentRevoked(chain,{registry:target.registry,contentId:contentIdOfAttestation(row)});
        };
        const [service,authority,subject,parent]=await Promise.all([
          snap.accountMatches(issuer,p.issuerCustodian),snap.accountMatches(root,p.rootCustodian),
          core.readAgentType(chain,p.agentProfileResolver,issuer),core.readAgentType(chain,p.agentProfileResolver,root),
          ...(qbft?p.links.map(prepare):[]),
        ] as const);
        if(!service||!authority||subject.type!=='service'||parent.type!=='org'){trace('deny_accounts');return {decision:'deny'};}
        trace('accounts');
        step='endorsement';
        const pair=kept&&kept.records.every(({record})=>record.query.blockHash===snap.blockHash)?kept:undefined;
        trace(pair?'endorsement_reused':'endorsement_new',pair?pair.until-now():undefined);
        step='core';
        const signed:SignedStatus[]=[];
        const result=await core.resolveProtectedRole(q,p.links,{
          async finalized(id,when) {
            if(id!==p.chainId || when!==q.now)return null;
            return snap;
          },
          async facet(proof) {
            // Core already verified this exact signature through the root
            // account. Also require the independently enrolled operator and
            // exact link signature, excluding substituted agent sessions.
            if(proof.authority!==p.root || proof.authorityBlock!==snap.blockHash || proof.at!==q.now ||
              !p.links.some(link=>link.signature===proof.signature &&
                core.protectedRoleAnchor(link.grant,p.attestationRegistry).digest===proof.digest) || !/^0x[0-9a-fA-F]{130}$/.test(proof.signature))
              return 'denied';
            return {decision:'authorized',checkedAt:q.now,freshUntil:snap.freshUntil};
          },
          async status(binding,when) {
            if(binding.authority!==p.root || when!==q.now)return null;
            const prior=pair?.records[signed.length];
            if(pair&&!prior)return null;
            // The status host refuses a read while its own checkpoint or signer
            // is mid-step. Ask again once with a new single-use nonce. Every answer is verified below exactly as before.
            let query:Challenge={type:station.statusQuery,nonce:prior?.record.query.nonce??crypto.randomUUID(),
              ...binding,at:prior?.record.query.at??when,blockHash:snap.blockHash};
            let result=prior;
            for(let attempt=0;!result&&attempt<2;attempt++){
              if(attempt){
                await new Promise(resolve=>setTimeout(resolve,400));
                query={...query,nonce:crypto.randomUUID()};
              }
              result=await status.read({...query})??undefined;
              trace('status_'+signed.length+'_try_'+attempt+(result?'_answered':'_refused'));
            }
            if(!result)return null;
            const record=result.record;
            if(!equal(record.query,query)||!hash(record.revision)||!Number.isSafeInteger(record.sequence)||
              record.sequence<1 || !Number.isSafeInteger(record.freshUntil)||record.freshUntil<=now()||
              record.freshUntil>query.at+60 || !['valid','suspended','revoked'].includes(record.status) ||
              !/^0x[0-9a-fA-F]{130}$/.test(result.signature) ||
              !await snap.reader.verifier.verifyHash({address:root,hash:digest(record),signature:result.signature})) {
              trace('status_'+signed.length+'_invalid');
              return null;
            }
            signed.push(result);
            return {...binding,status:record.status,checkedAt:when,
              freshUntil:Math.min(record.freshUntil,pair?.until??record.freshUntil)};
          },
        });
        if(result.decision!=='match'){trace('core_'+(result.decision==='indeterminate'?'indeterminate':'deny')+'_statuses_'+signed.length);return {decision:result.decision};}
        trace('core_match');
        step='recheck';
        if(result.checkedAt!==q.now || result.path.length!==2 || result.leafDigest!==digest(p.links[1]!.grant)) {
          trace('indeterminate_result_shape');
          return {decision:'indeterminate'};
        }
        if(!await snap.recheck()) {trace('indeterminate_head_moved');return {decision:'indeterminate'};}
        if(now()<at || result.freshUntil<=now() || result.freshUntil>snap.freshUntil) {
          trace(result.freshUntil<=now()?'indeterminate_expired':'indeterminate_fresh_bound',result.freshUntil-now());
          return {decision:'indeterminate'};
        }
        trace('match',result.freshUntil-now());
        const path=result.path.map(({role,subject})=>({role,subject}));
        recent?.remember(scope,pair?pair.records:signed,snap.point,{leafDigest:result.leafDigest,path});
        return {decision:'match',checkedAt:q.now,freshUntil:result.freshUntil,leafDigest:result.leafDigest,path} satisfies Grant;
      }catch{trace('threw_at_'+step);return {decision:'indeterminate'};}
  };
  return {
    async approvesStatusChange(input,signature) {
      // The issuer's one enrolled custodian signs through the issuer's own
      // account. Both are read at one block that is proved final. No session,
      // delegate, other account or bearer token can answer here.
      try {
        const command=statusCommand(input),at=now();
        if(command.issuer!==p.issuer||command.at>at||at-command.at>changeSignedForSeconds||
          typeof signature!=='string'||!/^0x[0-9a-fA-F]{130}$/.test(signature))return null;
        const hash=changeHash(command);
        const snap=await finalizedSnapshot(client,p,{now:at},now,options.commons,undefined,true);
        const [account,signed]=await Promise.all([snap.accountMatches(issuer,p.issuerCustodian),
          snap.reader.verifier.verifyHash({address:issuer,hash,signature})]);
        if(account!==true||signed!==true||!await snap.recheck())return null;
        return now()<snap.freshUntil?{hash,freshUntil:snap.freshUntil}:null;
      }catch{return null;}
    },
    checkIssuanceProfile(type,pins,facts) {
      try {
        const at=now();
        if(type===station.type && equal(pins,resources.pins) && facts.issuedAt<=at && at<facts.expiresAt &&
          facts.evidence.length===station.requiredEvidence.length && facts.evidence.every(e=>at-e.observedAt<resources.policy.maxEvidenceAgeSeconds) &&
          core.checkIssuanceProfile(resources.definition,resources.policy,pins,facts).decision==='match')
          return {decision:'match'};
      }catch{/* malformed profiles always fail closed */}
      return {decision:'deny'};
    },
    async resolveProtectedRole(type,inputQuery) {
      // The status host signs only for its own current head. When that head
      // moves under a new read the read is undecided. Read once more from the
      // live head inside the same query time. Nothing from the first is kept.
      const recent=qbft?options.recent:undefined;
      const scope=digest(p);
      const shared=<T>(work:Promise<T>)=>{
        if(!recent)return work;
        const mark:Promise<unknown>=work.then(()=>undefined,()=>undefined).then(()=>{if(recent.reading===mark)recent.reading=undefined;});
        recent.reading=mark;
        return work;
      };
      const usable=()=>Number.isSafeInteger(inputQuery?.now)?recent?.current(scope,inputQuery.now,now):undefined;
      // One read at a time. A caller that arrives during a read waits for it
      // and then takes the decision that read kept, if it applies.
      if(recent?.reading&&!usable())await recent.reading;
      const kept=usable();
      const first=await(kept?once(type,inputQuery,true):shared(once(type,inputQuery,true)));
      if(first.decision==='match'){
        // Read ahead after answering, so that the next caller does not wait.
        // A read that fails changes nothing: the kept decision stays until its own end.
        if(kept&&recent&&options.background&&!recent.reading&&kept.until-now()<endorsementMargin+refreshAhead&&
            !(recent.aheadFailed!==undefined&&Date.now()-recent.aheadFailed<aheadWaitMs))
          options.background(shared(once(type,{...expected,now:now()} as typeof inputQuery,false)).then(
            out=>{recent.aheadFailed=out.decision==='match'?undefined:Date.now();},()=>{recent.aheadFailed=Date.now();}));
        return first;
      }
      if(first.decision!=='indeterminate'||!Number.isSafeInteger(inputQuery?.now)||now()-inputQuery.now>8)return first;
      recent?.forget();
      return shared(once(type,inputQuery,false));
    },
  };
}
