import {DatabaseSync} from 'node:sqlite';
import {SignJWT,exportJWK,generateKeyPair} from 'jose';
import {afterEach,expect,it} from 'vitest';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import type {Action,IssuerProfile,TemporarySql} from '@ap-federation/federated-email';
import {createEmailAuthority,type HolderRequest} from '../src/authority.js';

const dbs:DatabaseSync[]=[];
afterEach(()=>{for(const d of dbs.splice(0)) d.close();});
const addr=(c:string)=>'0x'+c.repeat(40);
const id=()=>crypto.randomUUID();
async function setup(operation:'send'|'confirm'|'resume'='send') {
  const db=new DatabaseSync(':memory:');dbs.push(db);
  const store:TemporarySql={
    sql:{exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}
      catch(e){db.exec('ROLLBACK');throw e;}},
  };
  const {privateKey,publicKey}=await generateKeyPair('ES256');
  const state={at:1780000000000,approve:true,deliveries:0,lookups:0,version:true};
  const issuer=addr('3'),profile={account:'eip155:22:'+issuer} as IssuerProfile;
  const scope={subject:'eip155:11:'+addr('1'),estate:'ap-test',origin:'https://home.example.invalid',audience:addr('2')};
  const pins={estate:scope.estate,origin:scope.origin,audience:scope.audience,issuer:profile.account,chainId:11,
    kid:'email-holder:ap1-v1',publicKeyJwk:await exportJWK(publicKey),profileDigest:digest(profile)};
  const connection={holder:id(),request:id(),mailboxVersion:id()};
  const action:Action={operation,issuer,purpose:'email.connect',...(operation==='send'?{}:{challenge:id()})};
  const intent={scope,action,connection,operation:'proof'};
  const req:HolderRequest={binding:{...scope,...connection,validUntil:state.at+3600000},
    action,nonce:id(),expiresAt:state.at+30000,authorization:{intentDigest:digest(intent),decision:'match',
      consentDigest:digest({consent:true}),delegationDigest:digest({delegation:1}),validUntil:state.at+30000}};
  const sign=(request=req,overrides:Record<string,unknown>={})=>new SignJWT({
    request,iss:scope.origin,aud:pins.issuer,sub:scope.subject,jti:request.nonce,
    iat:Math.floor(state.at/1000),exp:Math.ceil(request.expiresAt/1000),...overrides,
  }).setProtectedHeader({alg:'ES256',kid:pins.kid,typ:'ap-email-holder+jwt'}).sign(privateKey);
  const limits={source:id(),holder:id(),destination:id()};
  const release={
    async inspect(r:HolderRequest){state.lookups++;return state.approve?{proofDigest:digest(r),validUntil:r.expiresAt,limits}:null;},
    async deliver(r:HolderRequest){
      state.deliveries++;
      return {proofDigest:digest(r),request:r.binding.request,mailboxVersion:state.version?r.binding.mailboxVersion:id(),
        address:'one@example.invalid'};
    },
  };
  const open=()=>createEmailAuthority(pins,release,store,()=>state.at);
  return {state,req,profile,pins,action,intent,sign,open,db};
}
it('redeems once across restarts, rechecks standing and releases only once for delivery',async()=>{
  const {sign,action,open,db,state,profile,req}=await setup();
  const proof=await sign();
  const attempts=await Promise.all([open().redeem(proof,action),open().redeem(proof,action)]);
  expect(attempts.filter(Boolean)).toHaveLength(1);
  const request=attempts.find(Boolean)!;
  expect(await open().redeem(await sign(),action)).toBeNull();
  expect(await open().current(request,action,profile,proof)).toBe(true);
  expect(await open().current(request,action,{...profile,lifetimeSeconds:1},proof)).toBe(false);
  expect(await open().current({...request,holder:id()},action,profile,proof)).toBe(false);
  const deliveries=await Promise.allSettled([open().mailbox(request,proof),open().mailbox(request,proof)]);
  expect(deliveries.filter(r=>r.status==='fulfilled')).toHaveLength(1);
  expect(state.deliveries).toBe(1);
  const stored=JSON.stringify(db.prepare('SELECT * FROM email_proof').all());
  for(const secret of [req.binding.subject,req.nonce,req.binding.holder,'one@example.invalid',proof])
    expect(stored).not.toContain(secret);
  state.approve=false;
  expect(await open().current(request,action,profile,proof)).toBe(false);
});
it('refuses signed changes before looking up the mailbox, including a different consented action',async()=>{
  const {req,sign,action,open,state,pins}=await setup();
  const valid=await sign();
  for(const token of [valid.slice(0,-10)+'AAAAAAAAAA',await sign(req,{iss:'https://else.invalid'}),
    await sign(req,{aud:[pins.issuer,'eip155:1:'+addr('7')]}),await sign(req,{jti:id()}),
    await sign(req,{sub:'eip155:11:'+addr('7')}),await sign(req,{email:'one@example.invalid'}),
    await sign({...req,expiresAt:req.expiresAt+1}),await sign({...req,binding:{...req.binding,request:id()}}),
    await sign({...req,binding:{...req.binding,origin:'https://else.invalid'}})])
    expect(await open().redeem(token,action)).toBeNull();
  expect(await open().redeem(valid,{...action,operation:'resume',challenge:id()})).toBeNull();
  expect(state.lookups).toBe(0);
});
it('checks a fresh, action-specific proof on confirm, resume, offer and receipt',async()=>{
  const {req,intent,sign,open,profile}=await setup();
  for(const operation of ['confirm','resume','receipt','offer'] as const) {
    const action={...req.action,operation,...(['confirm','resume'].includes(operation)?{challenge:id()}:{reference:id()})};
    const token=await sign({...req,action,nonce:id(),authorization:{...req.authorization,intentDigest:digest({...intent,action})}});
    const request=await open().redeem(token,action);
    expect(request).toBeTruthy();
    expect(await open().current(request!,action,profile,token)).toBe(true);
    await expect(open().mailbox(request!,token)).rejects.toThrow('holder_unavailable');
  }
});
it('stops on supersession, expiration or withdrawn consent before delivery',async()=>{
  for(const reason of ['version','time','revoked']) {
    const {sign,open,action,state}=await setup();
    const token=await sign(),request=await open().redeem(token,action);
    if(reason==='version') state.version=false;
    if(reason==='time') state.at+=30000;
    if(reason==='revoked') state.approve=false;
    await expect(open().mailbox(request!,token)).rejects.toThrow('holder_unavailable');
    if(reason!=='version') expect(state.deliveries).toBe(0);
  }
});

it.each(['confirm','resume'] as const)('bounds the post-code %s approval to redeemed live holder consent',async operation=>{
  const {sign,action,open,state,profile,req}=await setup(operation);
  const proof=await sign();
  const request=await open().redeem(proof,action);
  expect(request).toBeTruthy();
  expect(await open().confirmedUntil!(request!,action,profile,proof)).toBe(req.expiresAt);
  expect(await open().confirmedUntil!(request!,{...action,challenge:id()},profile,proof)).toBe(0);
  state.approve=false;
  expect(await open().confirmedUntil!(request!,action,profile,proof)).toBe(0);
  state.approve=true;
  state.at=req.expiresAt;
  expect(await open().confirmedUntil!(request!,action,profile,proof)).toBe(0);
});
