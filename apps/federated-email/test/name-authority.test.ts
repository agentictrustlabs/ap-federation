// Spec 464 §§3, 6. Holder proofs and enrolment pointers of the naming station.
import {DatabaseSync} from 'node:sqlite';
import {SignJWT,exportJWK,generateKeyPair} from 'jose';
import {afterEach,expect,it} from 'vitest';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {nameEnrolment,type Hex,type IssuerProfile,type Registration,type TemporarySql} from '@ap-federation/federated-email';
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
  const release={async inspect(r:NameHolderRequest){return state.approve?{proofDigest:digest(r),validUntil:r.expiresAt}:null;}};
  const open=()=>createNameAuthority(pins,release,store,()=>state.at);
  return {state,profile,registration,ids,proof,open,scope,privateKey,pins};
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
