// Spec 464 §§3, 6. Holder proofs and enrolment pointers of the naming station.
import {DatabaseSync} from 'node:sqlite';
import {SignJWT,exportJWK,generateKeyPair} from 'jose';
import {afterEach,expect,it} from 'vitest';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {memberOperation,nameEnrolment,type Hex,type IssuerProfile,type MemberRequest,type Registration,type TemporarySql} from '@ap-federation/federated-email';
import {memberRequestDigest,type MemberAction,type MemberHolderRequest} from '../src/member-authority.js';
import {createNameAuthority,type NameAction,type NameHolderRequest,type NameOperation} from '../src/name-authority.js';

const dbs:DatabaseSync[]=[];
afterEach(()=>{for(const d of dbs.splice(0)) d.close();});
const addr=(c:string)=>('0x'+c.repeat(40)) as Hex;
const h=(c:string)=>('0x'+c.repeat(64)) as Hex;
const id=()=>crypto.randomUUID();
async function setup() {
  const db=new DatabaseSync(':memory:');dbs.push(db);
  const store:TemporarySql={
    sql:{exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}
      catch(e){db.exec('ROLLBACK');throw e;}},
  };
  const {privateKey,publicKey}=await generateKeyPair('ES256');
  const state={at:1780000000000,approve:true};
  const issuer=addr('3'),profile={account:'eip155:22:'+issuer} as IssuerProfile;
  const scope={subject:'eip155:11:'+addr('1'),estate:'ap-test',origin:'https://home.example.invalid',audience:addr('2')};
  const pins={estate:scope.estate,origin:scope.origin,audience:scope.audience,issuer:profile.account,chainId:11,
    kid:'name-holder:ap1-v1',publicKeyJwk:await exportJWK(publicKey),profileDigest:digest(profile)};
  const registration:Registration={name:'sample.me',registry:addr('4'),chainId:22,owner:addr('1'),epoch:0n,blockNumber:9n,
    blockHash:h('5'),transactionHash:h('6'),logIndex:5,origin:{originChainId:11,credits:addr('7'),bridge:addr('8'),originTx:h('9'),
      originBlockNumber:3n,originBlockHash:h('a'),paidLogIndex:2,message:h('b')}};
  const ids=nameEnrolment(digest,registration);
  const link={holder:id(),request:id(),...ids,name:registration.name};
  function proof(operation:NameOperation,reference:string=ids.operationId,patch:Partial<typeof link>={}) {
    const registered={...link,...patch};
    const action:NameAction={operation,issuer,purpose:'name.register',reference};
    const intent={scope,operation:'proof',operationId:registered.operationId,action};
    const req:NameHolderRequest={binding:{...scope,...registered,validUntil:state.at+3600000},action,nonce:id(),expiresAt:state.at+30000,
      authorization:{intentDigest:digest(intent),decision:'match',consentDigest:digest({consent:true}),
        delegationDigest:digest({custody:1}),validUntil:state.at+30000}};
    return {action,req,token:()=>new SignJWT({request:req,iss:scope.origin,aud:pins.issuer,sub:scope.subject,jti:req.nonce,
      iat:Math.floor(state.at/1000),exp:Math.ceil(req.expiresAt/1000),
    }).setProtectedHeader({alg:'ES256',kid:pins.kid,typ:'ap-name-holder+jwt'}).sign(privateKey)};
  }
  const release={async inspect(r:NameHolderRequest|MemberHolderRequest){return state.approve?{proofDigest:digest(r),validUntil:r.expiresAt}:null;}};
  const open=()=>createNameAuthority(pins,release,store,()=>state.at);
  // Spec 465 §4. The member type of the same issuer, attested by the same estate key.
  const memberProfile={account:profile.account,typeId:'https://catalog.example.invalid/EstateMember'} as IssuerProfile;
  const members=()=>createNameAuthority(pins,release,store,()=>state.at,{profileDigest:digest(memberProfile)});
  const operationId=memberOperation(digest,scope);
  function member(operation:'member'|'offer'='member',patch:Partial<MemberRequest>={},reference:string=operationId,typ='ap-name-holder+jwt') {
    const binding:MemberRequest={...scope,holder:link.holder,request:operationId,operationId,validUntil:state.at+3600000,...patch};
    const action={operation,issuer,purpose:'estate.member' as const,reference};
    const intent={scope:{subject:binding.subject,estate:binding.estate,origin:binding.origin,audience:binding.audience},
      operation:'proof',operationId:binding.operationId,action};
    const req:MemberHolderRequest={binding,action,nonce:id(),expiresAt:state.at+30000,
      authorization:{intentDigest:digest(intent),decision:'match',consentDigest:digest({consent:true}),
        delegationDigest:digest({custody:1}),validUntil:state.at+30000}};
    return {action:action as MemberAction,req,token:()=>new SignJWT({request:req,iss:scope.origin,aud:pins.issuer,sub:binding.subject,jti:req.nonce,
      iat:Math.floor(state.at/1000),exp:Math.ceil(req.expiresAt/1000),
    }).setProtectedHeader({alg:'ES256',kid:pins.kid,typ}).sign(privateKey)};
  }
  return {state,profile,registration,ids,proof,open,scope,privateKey,pins,members,member,memberProfile,operationId,issuer};
}

it('enrols coordinates under the ids they produce and returns them from the ledger',async()=>{
  const f=await setup(),a=f.open();
  expect(await a.settled(f.ids.operationId)).toBeNull();
  expect(await a.enrol(await f.proof('enrol').token(),f.registration)).toEqual({state:'enrolled',operationId:f.ids.operationId});
  // A second enrolment of the same facts is the same record. The ledger survives a new instance.
  expect((await f.open().enrol(await f.proof('enrol').token(),f.registration)).state).toBe('enrolled');
  const settled=await f.open().settled(f.ids.operationId);
  expect(settled).toEqual({...f.ids,subject:f.scope.subject,registration:f.registration});
  expect(typeof settled!.registration.epoch).toBe('bigint');
});

it('refuses an enrolment whose ids, owner, name or proof do not match the coordinates',async()=>{
  const f=await setup(),a=f.open();
  const token=()=>f.proof('enrol').token();
  expect((await a.enrol(await token(),{...f.registration,logIndex:6})).state).toBe('refused');
  expect((await a.enrol(await token(),{...f.registration,owner:addr('c')})).state).toBe('refused');
  expect((await a.enrol(await token(),{...f.registration,origin:{...f.registration.origin!,message:h('c')}})).state).toBe('refused');
  expect((await a.enrol(await token(),{...f.registration,origin:undefined})).state).toBe('refused');
  expect((await a.enrol(await f.proof('registered').token(),f.registration)).state).toBe('refused');
  const used=await token();
  expect((await a.enrol(used,f.registration)).state).toBe('enrolled');
  expect((await a.enrol(used,f.registration)).state).toBe('refused');
  f.state.approve=false;
  expect((await a.enrol(await token(),f.registration)).state).toBe('refused');
});

it('redeems a proof once for its exact action and keeps it current for the same request',async()=>{
  const f=await setup(),a=f.open();
  const p=f.proof('registered'),token=await p.token();
  expect(await a.current(p.req.binding,p.action,f.profile,token)).toBe(false);
  expect(await a.redeem(token,p.action)).toEqual(p.req.binding);
  expect(await a.redeem(token,p.action)).toBeNull();
  expect(await a.current(p.req.binding,p.action,f.profile,token)).toBe(true);
  expect(await a.current({...p.req.binding,name:'other.me'},p.action,f.profile,token)).toBe(false);
  expect(await a.current(p.req.binding,p.action,{account:'eip155:22:'+addr('d')} as IssuerProfile,token)).toBe(false);
  expect(await a.redeem(await f.proof('registered').token(),{...p.action,operation:'offer'})).toBeNull();
  expect(await a.redeem(await f.proof('registered',h('c')).token(),{...p.action,reference:h('c')})).toBeNull();
  const offer=f.proof('offer',id());
  expect(await a.redeem(await offer.token(),offer.action)).toEqual(offer.req.binding);
  f.state.at+=31000;
  expect(await a.redeem(await p.token(),p.action)).toBeNull();
});

const wanted=(f:{issuer:Hex}):MemberAction=>({operation:'member',purpose:'estate.member',issuer:f.issuer});

it('redeems an estate attestation of membership once and records what it verified',async()=>{
  const f=await setup(),a=f.members();
  const p=f.member(),token=await p.token();
  const ref={requestDigest:memberRequestDigest(p.req.binding),operationId:f.operationId};
  expect(await a.attested(ref)).toBeNull();
  // The issuer does not know the operation yet. The authority requires the recomputed one.
  expect(await a.redeem(token,wanted(f))).toEqual(p.req.binding);
  expect(await a.redeem(token,wanted(f))).toBeNull();
  expect(await a.current(p.req.binding,p.action,f.memberProfile,token)).toBe(true);
  expect(await a.current(p.req.binding,wanted(f),f.memberProfile,token)).toBe(true);
  // Each type has its own profile. The naming profile does not stand for the member type.
  expect(await a.current(p.req.binding,p.action,f.profile,token)).toBe(false);
  expect(await a.current({...p.req.binding,holder:id()},p.action,f.memberProfile,token)).toBe(false);
  const {subject,validUntil,holder,estate,origin,audience,request}=p.req.binding;
  const held=await f.members().attested(ref);
  expect(held).toEqual({subject,validUntil,freshUntil:p.req.expiresAt,binding:{request,holder,estate,origin,audience}});
  // Another request or operation has no record, and a record ends with its proof.
  expect(await a.attested({...ref,requestDigest:h('c')})).toBeNull();
  expect(await a.attested({...ref,operationId:h('c')})).toBeNull();
  expect(await a.attested({...ref,extra:1} as never)).toBeNull();
  f.state.at+=30000;
  expect(await a.attested(ref)).toBeNull();
  // A later proof with another validity and nonce is the same request.
  const later=f.member('member',{validUntil:f.state.at+3600000});
  expect(await a.redeem(await later.token(),later.action)).toEqual(later.req.binding);
  expect(memberRequestDigest(later.req.binding)).toBe(ref.requestDigest);
  expect((await a.attested(ref))!.validUntil).toBe(later.req.binding.validUntil);
  // An offer read is redeemed for its handle and leaves no record of an attestation.
  f.state.at+=30000;
  const offer=f.member('offer',{},id());
  expect(await a.redeem(await offer.token(),offer.action)).toEqual(offer.req.binding);
  expect(await a.attested(ref)).toBeNull();
});

it('refuses a member proof for another estate, origin, audience, subject chain or operation id',async()=>{
  const f=await setup(),a=f.members();
  const refused=async(patch:Partial<MemberRequest>,reference?:string)=>{
    const p=f.member('member',patch,reference);
    expect(await a.redeem(await p.token(),wanted(f))).toBeNull();
    expect(await a.redeem(await p.token(),p.action)).toBeNull();
  };
  const other=(scope:{subject?:string;estate?:string;origin?:string})=>{
    const next=memberOperation(digest,{...f.scope,...scope});
    return [{...scope,operationId:next,request:next},next] as const;
  };
  // The id is recomputed. One that stands for other values, or for nothing, is refused.
  await refused({operationId:h('c'),request:h('c')},h('c'));
  await refused({estate:'other-estate'});
  await refused(...other({estate:'other-estate'}));
  await refused(...other({origin:'https://other.example.invalid'}));
  await refused(...other({subject:'eip155:12:'+addr('1')}));
  await refused({audience:addr('9')});
  await refused({request:id()});
  await refused({holder:f.operationId});
  await refused({validUntil:f.state.at+3600001});
  await refused({name:'sample.me'} as never);
  // The signed action carries the operation id as its reference.
  await refused({},h('c'));
  const p=f.member();
  expect(await a.redeem(await p.token(),{...wanted(f),reference:h('c')})).toBeNull();
  expect(await a.redeem(await p.token(),{...wanted(f),issuer:addr('d')})).toBeNull();
  expect(await a.redeem(await p.token(),{...wanted(f),operation:'offer',reference:id()})).toBeNull();
  // Another agent of the same estate is another membership, and it is accepted as such.
  const [patch,next]=other({subject:'eip155:11:'+addr('c')});
  const second=f.member('member',patch,next);
  expect(await a.redeem(await second.token(),wanted(f))).toEqual(second.req.binding);
  f.state.approve=false;
  expect(await a.redeem(await f.member().token(),wanted(f))).toBeNull();
});

it('never takes a name proof for a member proof, or a member proof for a name proof',async()=>{
  const f=await setup(),a=f.members();
  // A name proof presented for membership, and a member proof presented for a name.
  expect(await a.redeem(await f.proof('registered').token(),wanted(f))).toBeNull();
  expect(await a.redeem(await f.proof('registered',f.operationId).token(),wanted(f))).toBeNull();
  const p=f.member();
  expect(await a.redeem(await p.token(),{operation:'registered',purpose:'name.register',issuer:f.issuer,reference:f.operationId})).toBeNull();
  expect(await a.redeem(await p.token(),{operation:'registered',purpose:'name.register',issuer:f.issuer,reference:f.ids.operationId})).toBeNull();
  expect(await a.redeem(await p.token(),{...wanted(f),purpose:'other.purpose'} as never)).toBeNull();
  // Names are verified exactly as before beside the member type.
  const name=f.proof('registered'),token=await name.token();
  expect(await a.redeem(token,name.action)).toEqual(name.req.binding);
  expect(await a.current(name.req.binding,name.action,f.profile,token)).toBe(true);
  expect(await a.current(name.req.binding,name.action,f.memberProfile,token)).toBe(false);
  expect(await a.attested({requestDigest:h('c'),operationId:name.req.binding.operationId})).toBeNull();
  // Without the member profile digest this authority verifies no member proof and holds no record.
  const plain=f.open(),q=f.member();
  expect(await plain.redeem(await q.token(),wanted(f))).toBeNull();
  expect(await plain.attested({requestDigest:memberRequestDigest(q.req.binding),operationId:f.operationId})).toBeNull();
  expect(()=>createNameAuthority(f.pins,{inspect:async()=>null},{sql:{exec:()=>({toArray:()=>[]})},transactionSync:fn=>fn()},Date.now,
    {profileDigest:f.pins.profileDigest})).toThrow();
});
