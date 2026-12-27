import {loadCore as load} from './checked-core.js';
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import {dataKeys} from './vault-custody.js';
import {ChallengeRelease} from '../src/challenge-release.js';
import {createPrivateVault} from '../src/issuer-vault.js';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {testCustodian} from './test-custodian.js';
import {afterEach,expect,it} from 'vitest';
import {CompactSign,generateKeyPair,exportJWK,jwtVerify} from 'jose';
import {
  type Action, type EmailRequest, type Hex, type IssuerTransaction, type TemporarySql, verifyEmailReceipt,
} from '@ap-federation/federated-email';
import {emailWorker, type EmailPins, type Services} from '../src/worker.js';
import {emailVaultOperator} from '../src/vault.js';
import front from '../src/front.js';

const databases:DatabaseSync[]=[];
afterEach(()=>{for(const d of databases.splice(0)) d.close();});
const word=(c:string,n=64):Hex=>('0x'+c.repeat(n)) as Hex;
const opaque=()=>crypto.randomUUID();
const at=Date.now();

async function setup(release?:ChallengeRelease) {
  const db=new DatabaseSync(':memory:');
  databases.push(db);
  const storage:TemporarySql={
    sql:{exec:(query,...args)=>{const rows=db.prepare(query).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}
      catch(e){db.exec('ROLLBACK');throw e;}},
  };
  // A synthetic remote service owns this ephemeral key. The worker only
  // receives the public point, delegated workload tokens and RPC bindings.
  const testHsm=testCustodian();
  const {jwk}=testHsm;
  const receiptKey=await generateKeyPair('ES256');
  const {kty,crv,x,y}=await exportJWK(receiptKey.publicKey);
  const did='did:web:email.example.invalid:a:'+word('a',40);
  const pins:EmailPins={
    from:'service@example.invalid',akcs:{baseUrl:'https://keys.example.invalid',tenantId:'email',keyId:'issuance'},
    receipt:{did,kid:did+'#receipt',publicKeyJwk:{kty,crv,x,y}},
    profile:{
      account:'eip155:41:'+word('a',40),did,typeId:'https://catalog.example.invalid/EmailVerified',
      context:{mailboxVerified:'https://catalog.example.invalid/mailboxVerified'},keyId:'issuer-key:vc-jose:mailbox-1',
      publicKeyJwk:jwk,pins:{definitionDigest:word('b'),policyDigest:word('c')},frameworkDigest:word('d'),
      rootDigest:word('e'),lifetimeSeconds:86400,revocationList:'https://email.example.invalid/status/revocation',
      suspensionList:'https://email.example.invalid/status/suspension',tokenList:'token',
    },
  };
  const approved:EmailRequest={
    subject:'eip155:44:'+word('3',40),request:opaque(),holder:opaque(),mailboxVersion:opaque(),
    estate:'first',origin:'https://first.example.invalid',audience:word('8',40),validUntil:at+600_000,
    limits:{source:opaque(),destination:opaque(),holder:opaque()},
  };
  const row=new Map<string,object>();
  const proofs=new Map<string,Action>();
  const state={now:at,allow:true,grant:true,version:approved.mailboxVersion,mailbox:'holder@example.invalid',
    code:'',sent:0,signatures:0,releaseDigest:'',authorityTokenLifetime:30_000,redirect:false,wrongKey:false,
    published:'unknown' as 'unknown'|'valid'|'revoked',checkProfile:true,level:'CVM_WRAPPED'};
  const vault=emailVaultOperator(pins.profile,{
    async transaction(fn) {
      const data=structuredClone(row);
      const tx:IssuerTransaction={
        async read(key){return data.get(key)??null;},
        async create(key,item){if(data.has(key)) throw Error('conflict');data.set(key,item);},
        async allocated(){return false;},
      };
      const result=await fn(tx);
      data.forEach((v,k)=>row.set(k,v));
      return result;
    },
    async status(){return state.published;},
  },async origin=>({...origin,events:[]}));
  const env:Services={
    EMAIL_ISSUER:JSON.stringify(pins),
    AUTHORITY:{
      async redeem(proof,action) {
        const expected=proofs.get(proof);
        proofs.delete(proof);
        return JSON.stringify(action)===JSON.stringify(expected)?approved:null;
      },
      async current(){return state.allow;},
      async mailbox(connection){return {request:connection.request,mailboxVersion:state.version,address:state.mailbox};},
    },
    TRUST:{
      async checkIssuanceProfile(){return {decision:state.checkProfile?'match':'deny'};},
      async resolveProtectedRole(type,q) {
        if (type!=='EmailVerified' || q.purpose!=='email.connect' || q.assurance!=='independent-mailbox-control' ||
            q.subject!==pins.profile.account || q.audience!==approved.audience || !state.grant) return {decision:'deny'};
        return {decision:'match',leafDigest:word('f'),checkedAt:q.now,freshUntil:q.now+30,
          path:[{subject:'root',role:'accreditor'},{subject:q.subject,role:'issuer'}]};
      },
    },
    MAIL:{async send(message){
      expect(Object.keys(message).sort()).toEqual(['from','subject','text','to']);
      expect(message.to).toBe(state.mailbox);
      expect(message.from).toBe(pins.from);
      state.code=message.text.match(/\b\d{8}\b/)![0]!;
      state.sent++;
    }},
    ISSUER_VAULT:vault,
    DELEGATION:{
      async workload(access){return {...access,token:'synthetic',expiresAt:state.now+state.authorityTokenLifetime};},
      async issuanceEvidence(r,claims) {
        expect(r.issuer).toBe(pins.profile.account);
        expect(claims.issuer_key_id).toBe(pins.profile.keyId);
        state.releaseDigest=claims.digest;
        return {audience:'email',evidenceToken:'one-release'};
      },
      async signConnection(receipt){
        return new CompactSign(new TextEncoder().encode(JSON.stringify(receipt.payload)))
          .setProtectedHeader(receipt.header).sign(receiptKey.privateKey);
      },
    },
    AKCS:{async fetch(request){
      expect(request.redirect).toBe('manual');
      expect(request.headers.get('authorization')).toBe('Bearer synthetic');
      expect(request.headers.get('x-akcs-tenant-id')).toBe('email');
      if (state.redirect) return new Response(null,{status:302,headers:{location:'https://untrusted.example.invalid/'}});
      const base={protectionLevel:state.level,publicKeyJwk:{...(state.wrongKey?pins.receipt.publicKeyJwk:jwk),kid:'issued-key'}};
      const path=new URL(request.url).pathname;
      if(path==='/v1/keys/issuance/public-key') return Response.json(base);
      expect(path).toBe('/v1/keys/issuance/sign');
      const body=await request.text();
      expect(request.headers.get('x-akcs-body-sha256')).toBe(createHash('sha256').update(body).digest('base64url'));
      const data=JSON.parse(body);
      expect(data).toEqual({digest:state.releaseDigest,signingPurpose:'ES256_ISSUE_SHA256',
        authority:{audience:'email',evidenceToken:'one-release'}});
      const signature=testHsm.signReleasedDigest(data.digest);
      state.signatures++;
      return Response.json({...base,signatureEncoding:'RS_64',signature:'0x'+Buffer.from(signature).toString('hex')});
    }},
  };
  function proof(operation:Action['operation'],input:Record<string,string>) {
    const handle=opaque();
    const reference=input.receiptRef??input.offerRef;
    proofs.set(handle,{operation,purpose:'email.connect',issuer:word('a',40),
      ...(input.challenge?{challenge:input.challenge}:{}),...(reference?{reference}:{})});
    return handle;
  }
  async function post(op:Action['operation'],input:Record<string,string>={},handle=proof(op,input)) {
    // Recreate the binding on every operation, keeping only the SQL and vault.
    const binding=emailWorker(env,storage,()=>state.now,release);
    const res=await binding.fetch(new Request('https://issuers.internal/'+op,{method:'POST',
      headers:{'content-type':'application/json'},body:JSON.stringify({proof:handle,...input})}));
    expect(res.headers.get('cache-control')).toBe('no-store');
    return await res.json() as Record<string,string>;
  }
  return {post,proof,state,approved,pins,env,row,db,storage};
}

it('one code links the exact mailbox and delivers a signed email credential after publication',async()=>{
  const {post,proof,state,approved,pins,row,db}=await setup();
  const sendProof=proof('send',{});
  const {challenge}=await post('send',{},sendProof);
  expect(state.sent).toBe(1);
  expect((await post('send',{},sendProof)).state).toBe('accepted');
  expect(state.sent).toBe(1);
  const result=await post('confirm',{challenge:challenge!,code:state.code});
  expect(result.state).toBe('recorded');
  expect(await post('resume',{challenge:challenge!})).toEqual(result);
  expect(state.signatures).toBe(1);
  const receipt=(await post('receipt',{receiptRef:result.receiptRef!})).receipt!;
  const {request,holder,audience,estate,origin,mailboxVersion}=approved;
  await verifyEmailReceipt(receipt,pins.receipt,{receiptRef:result.receiptRef!,offerRef:result.offerRef!,
    request,holder,audience,estate,origin,challenge:challenge!,mailboxVersion},at);
  const offer=()=>post('offer',{offerRef:result.offerRef!});
  expect((await offer()).state).toBe('refused');
  state.published='valid';
  const response=await offer();
  expect(response.type).toBe('EmailVerified');
  expect(response.format).toBe('vc+jwt');
  const {payload,protectedHeader}=await jwtVerify(response.credential!,pins.profile.publicKeyJwk,{algorithms:['ES256']});
  expect(protectedHeader.kid).toBe(pins.profile.did+'#'+pins.profile.keyId);
  expect(payload.issuer).toBe(pins.profile.did);
  expect(payload.holder).toBe(approved.subject);
  expect(payload.credentialSubject).toEqual({mailboxVerified:true});
  expect(payload.credentialStatus).toHaveLength(2);
  state.published='revoked';
  expect((await offer()).state).toBe('refused');
  const saved=JSON.stringify([...row,db.prepare('SELECT * FROM mailbox_attempt').all()]);
  expect(saved).not.toContain(state.mailbox);
  expect(db.prepare('SELECT check_value FROM mailbox_attempt').get()?.check_value).toBeNull();
  expect((await post('registered',{operationId:word('7')})).state).toBe('refused');
});

it('confirm delivers the receipt and the credential in its own answer when the release gate passes',async()=>{
  const {post,state,approved,pins}=await setup();
  const {challenge}=await post('send');
  // The gate does not pass: the references stand and nothing is delivered.
  const held=await post('confirm',{challenge:challenge!,code:state.code}) as Record<string,any>;
  expect(held.state).toBe('recorded');
  expect(held.delivered).toBeUndefined();
  // The lists are live. A resume of the same challenge delivers what that one code produced, signed once.
  state.published='valid';
  const result=await post('resume',{challenge:challenge!}) as Record<string,any>;
  expect(result).toMatchObject({state:'recorded',receiptRef:held.receiptRef,offerRef:held.offerRef});
  expect(state.signatures).toBe(1);
  const {request,holder,audience,estate,origin,mailboxVersion}=approved;
  await verifyEmailReceipt(result.delivered.receipt,pins.receipt,{receiptRef:result.receiptRef,offerRef:result.offerRef,
    request,holder,audience,estate,origin,challenge:challenge!,mailboxVersion},at);
  const {payload}=await jwtVerify(result.delivered.credential,pins.profile.publicKeyJwk,{algorithms:['ES256']});
  expect(payload.holder).toBe(approved.subject);
  expect((await post('offer',{offerRef:result.offerRef})).credential).toBe(result.delivered.credential);
  // A revoked credential is never delivered.
  state.published='revoked';
  expect((await post('resume',{challenge:challenge!}) as Record<string,any>).delivered).toBeUndefined();
});

it('mail delivery refuses substituted versions, extra recipients and withdrawn grants without enumeration',async()=>{
  for(const update of [{version:opaque()},{mailbox:'wrong@example.invalid,other@example.invalid'},{grant:false},{allow:false}]) {
    const {post,state}=await setup();
    Object.assign(state,update);
    expect((await post('send')).state).toBe('accepted');
    expect(state.sent).toBe(0);
  }
});

it('fails closed on substituted keys, unprotected custody, an expired token, policy withdrawal or redirection',async()=>{
  for(const update of [{wrongKey:true},{redirect:true},{authorityTokenLifetime:0},{authorityTokenLifetime:61_000},
    {checkProfile:false},{level:'DEV_LOCAL'}]){
    const {post,state,row}=await setup();
    const {challenge}=await post('send');
    Object.assign(state,update);
    expect((await post('confirm',{challenge:challenge!,code:state.code})).state).toBe('pending');
    expect(state.signatures).toBe(0);
    expect([...row.keys()].some(k=>k.startsWith('credential.issued:'))).toBe(false);
  }
});

it('never echoes a service error or routes to a caller-selected challenge object',async()=>{
  let id='';
  const stub={idFromName:(value:string)=>{id=value;return {};},get:()=>({async fetch(){throw Error('upstream');}})};
  const res=await front.fetch(new Request('https://issuers.internal/send'),{CHALLENGES:stub as unknown as DurableObjectNamespace});
  expect(id).toBe('email-verification-v1');
  expect(res.status).toBe(503);
  expect(await res.json()).toEqual({state:'unavailable'});
});

it('recovers an expired reservation in the encrypted ledger under the same mailbox',async()=>{
  const vc=await load('verifiable-credentials'),envelopes=await load('vault');
  const release=new ChallengeRelease();
  const {env,approved,pins,post,state,storage}=await setup(release);
  const {keyId,provider}=dataKeys(pins.profile.account,at);
  const config={profile:pins.profile,receipt:pins.receipt,audience:approved.audience,grantDigest:word('f'),keyId};
  const clock=()=>state.now;
  env.AUTHORITY.confirmedUntil=async()=>clock()+20_000;
  const open=()=>createPrivateVault(config,storage,{...vc,...envelopes},provider,{
    TRUST:env.TRUST,
    CONFIRMED:{current:ref=>release.current(ref,env.AUTHORITY,clock)},
    PUBLISHED:{async current(head){return {...head,freshUntilMs:clock()+10_000};},
      async held(){return {issuer:pins.profile.account,sequence:1,count:1,inventoryDigest:word('9'),freshUntilMs:clock()+10_000};}},
  },clock);
  const evidence=env.DELEGATION.issuanceEvidence;
  let abandoned='';
  env.ISSUER_VAULT=open().vault;
  env.DELEGATION.issuanceEvidence=async r=>{abandoned=digest(r);throw Error('offline');};
  const first=(await post('send')).challenge!;
  expect((await post('confirm',{challenge:first,code:state.code})).state).toBe('pending');
  expect(abandoned).toBeTruthy();
  state.now+=300_000;
  env.ISSUER_VAULT=open().vault;
  env.DELEGATION.issuanceEvidence=async(r,claims)=>{
    expect(await open().current(abandoned)).toBeNull();
    expect(await open().current(digest(r))).toMatchObject({reservationDigest:digest(r),subject:approved.subject});
    return evidence(r,claims);
  };
  const challenge=(await post('send')).challenge!;
  const retry=await post('confirm',{challenge,code:state.code});
  expect(retry.state).toBe('recorded');
  expect(await post('resume',{challenge})).toEqual(retry);
  expect((await post('receipt',{receiptRef:retry.receiptRef!})).receipt).toBeTruthy();
  expect((await post('offer',{offerRef:retry.offerRef!})).format).toBe('vc+jwt');
  expect(await open().source.current()).toMatchObject({sequence:1,count:1});
});

it('binds one verified challenge to an encrypted reservation, released inventory and signed handoff',async()=>{
  const vc=await load('verifiable-credentials'),envelopes=await load('vault');
  const release=new ChallengeRelease();
  const {env,approved,pins,db,post,state,storage}=await setup(release);
  const {keyId,provider}=dataKeys(pins.profile.account,at);
  const config={profile:pins.profile,receipt:pins.receipt,audience:approved.audience,grantDigest:word('f'),keyId};
  let published=false,holder=true,clock=at,confirmations=0,heldSequence=1;
  const exact:number[]=[];
  env.AUTHORITY.confirmedUntil=async()=>{confirmations++;return holder?at+20_000:0;};
  const open=()=>createPrivateVault(config,storage,{...vc,...envelopes},provider,{
    TRUST:env.TRUST,
    CONFIRMED:{current:ref=>release.current(ref,env.AUTHORITY,()=>at)},
    PUBLISHED:{async current(head){
      exact.push(head.sequence);
      return published?{...head,freshUntilMs:at+10_000}:null;
    },async held(){
      // An earlier set of this issuer is live. It does not name the new credential.
      return published?{issuer:pins.profile.account,sequence:heldSequence,count:1,inventoryDigest:word('9'),freshUntilMs:at+10_000}:null;
    }},
  },()=>clock);
  const port=open();
  env.ISSUER_VAULT=port.vault;
  const evidence=env.DELEGATION.issuanceEvidence;
  let reservation='',approvals=0;
  env.DELEGATION.issuanceEvidence=async(r,claims)=>{
    reservation=digest(r);
    expect(await open().current(word('b'))).toBeNull();
    holder=false;
    expect(await open().current(reservation)).toBeNull();
    holder=true;
    state.grant=false;
    expect(await open().current(reservation)).toBeNull();
    state.grant=true;
    const resolve=env.TRUST.resolveProtectedRole;
    const before=confirmations;
    let overlapped=false;
    env.TRUST.resolveProtectedRole=async(...args)=>{
      const grant=await resolve(...args);
      overlapped=confirmations>before;
      clock=at+20_000;
      return grant;
    };
    expect(await open().current(reservation)).toBeNull();
    expect(overlapped).toBe(true);
    clock=at;
    env.TRUST.resolveProtectedRole=resolve;
    expect(await open().current(reservation)).toEqual({reservationDigest:reservation,subject:approved.subject,
      validUntil:approved.validUntil,grantDigest:config.grantDigest,freshUntil:at+20_000});
    approvals++;
    return evidence(r,claims);
  };
  expect(await open().source.current()).toBeNull();
  const send=await post('send');
  const challenge=send.challenge!;
  expect((await post('confirm',{challenge,code:'invalid'})).state).toBe('refused');
  expect(approvals).toBe(0);
  const result=await post('confirm',{challenge,code:state.code});
  expect(approvals).toBe(1);
  expect(result.state).toBe('recorded');
  expect(await open().current(reservation)).toBeNull();
  expect(await post('resume',{challenge})).toEqual(result);
  expect(state.signatures).toBe(1);
  const offer=()=>post('offer',{offerRef:result.offerRef!});
  expect((await offer()).state).toBe('refused');
  const head=await open().source.current();
  expect(head).toMatchObject({issuer:config.profile.account,count:1,sequence:1});
  expect(await open().source.authorizeRelease(head!)).toBe(true);
  expect((await open().source.restore(head!)).map(s=>s.list)).toEqual([pins.profile.keyId,pins.profile.tokenList]);
  expect(await open().source.authorizeRelease({...head!,sequence:2})).toBe(false);
  await expect(open().source.restore({...head!,inventoryDigest:word('9')})).rejects.toThrow();
  const projection=await open().source.projection();
  expect(projection.head).toEqual(head);
  projection.check();
  // A live set that is ahead of this ledger is not this issuer's history.
  published=true;heldSequence=2;
  expect((await offer()).state).toBe('refused');
  // The set that is live names an earlier inventory with the same sequence
  // bound. The offer is released from it, and the exact inventory is
  // published afterwards without the reader waiting.
  heldSequence=1;exact.length=0;
  const offered=await offer();
  expect(offered.format).toBe('vc+jwt');
  expect(exact).toEqual([1]);
  state.grant=false;
  expect(await open().source.current()).toBeNull();
  // A valid head alone never authorizes a final release after withdrawal.
  expect(await open().source.authorizeRelease(projection.head)).toBe(false);
  state.grant=true;
  const stored=JSON.stringify(['batches','lookup','inventory'].map(t=>db.prepare('SELECT * FROM '+t).all()));
  for(const secret of [offered.credential!,approved.subject,approved.mailboxVersion,approved.request,reservation,state.mailbox])
    expect(stored).not.toContain(secret);
  db.exec('DELETE FROM lookup WHERE tag=(SELECT tag FROM lookup LIMIT 1)');
  expect(()=>projection.check()).toThrow();
  expect(await open().source.current()).toBeNull();
  expect((await offer()).state).toBe('refused');
});

it('prepares only public trust, then checks both live grants and both holder decisions again',async()=>{
  const {env,storage,approved,state,post}=await setup();
  let checks=0, inspections=0;
  const resolve=env.TRUST.resolveProtectedRole;
  env.TRUST.resolveProtectedRole=async(t,q)=>{
    checks++;
    expect(q.audience).toBe(approved.audience);
    return resolve(t,q);
  };
  env.AUTHORITY.current=async()=>++inspections===1;
  const prepare=(body?:string)=>emailWorker(env,storage,()=>at).fetch(new Request('https://issuers.internal/prepare-email',{
    method:'POST',headers:{'x-ap-audience':approved.audience},body,
  }));
  expect((await prepare('{}')).status).toBe(204);
  expect(checks).toBe(0);
  expect((await prepare()).status).toBe(204);
  expect([checks,inspections,state.sent]).toEqual([1,0,0]);
  expect((await post('send')).state).toBe('accepted');
  expect([checks,inspections,state.sent]).toEqual([3,2,0]);
});

it('overlaps independent checks without accepting an expired grant or a rejected holder',async()=>{
  for(const failure of ['none','expired','denied']) {
    const {env,post,state}=await setup();
    const resolve=env.TRUST.resolveProtectedRole;
    let reads=0,live=0;
    env.TRUST.resolveProtectedRole=async(t,q)=>{
      const n=++reads;
      await Promise.resolve();
      if(live!==n)throw Error('serial');
      const grant=await resolve(t,q);
      if(failure==='expired' && n===2 && grant.decision==='match')return {...grant,freshUntil:q.now};
      return grant;
    };
    env.AUTHORITY.current=async()=>++live===1||failure!=='denied';
    await post('send');
    expect([reads,live,state.sent]).toEqual([2,2,failure==='none'?1:0]);
  }
});

it('renews only the exact live confirmation through a fresh single-use holder proof',async()=>{
  const release=new ChallengeRelease();
  const {env,storage,state,approved,proof,post}=await setup(release);
  const {challenge}=await post('send');
  const inputs={challenge:challenge!,code:state.code};
  const first=proof('confirm',inputs);
  const id=crypto.randomUUID();
  const headers={'content-type':'application/json','x-ap-continuation':id};
  const rpc=(path:string,body:object,tag=id)=>emailWorker(env,storage,()=>at,release).fetch(
    new Request('https://issuers.internal/'+path,{method:'POST',headers:{...headers,'x-ap-continuation':tag},body:JSON.stringify(body)}));
  const renewal=proof('confirm',inputs);
  const renew=(token:string,tag=id)=>rpc('continue-email',{proof:token},tag).then(r=>r.status);
  expect(await renew(renewal)).toBe(403);
  const sign=env.DELEGATION.issuanceEvidence;
  const seen:string[]=[];
  const responses:number[]=[];
  let before=0,after=0;
  env.AUTHORITY.current=async(_r,_a,_p,p)=>{seen.push(p);return true;};
  env.AUTHORITY.confirmedUntil=async(_r,_a,_p,p)=>p===renewal?at+26000:at+500;
  env.DELEGATION.issuanceEvidence=async(r,claims)=>{
    before=(await release.current(r,env.AUTHORITY,()=>at))?.freshUntil??0;
    responses.push(await renew(first),await renew(renewal,crypto.randomUUID()),
      await renew(proof('resume',inputs)),await renew(proof('confirm',{challenge:opaque()})));
    const original=approved.holder;
    approved.holder=opaque();
    responses.push(await renew(proof('confirm',inputs)));
    approved.holder=original;
    responses.push(await renew(renewal),await renew(renewal));
    after=(await release.current(r,env.AUTHORITY,()=>at))?.freshUntil??0;
    return sign(r,claims);
  };
  const result=await rpc('confirm',{...inputs,proof:first});
  expect(await result.json()).toMatchObject({state:'recorded'});
  expect(responses).toEqual([403,403,403,403,403,204,403]);
  expect(before).toBe(at+500);
  expect(after).toBe(at+26000);
  expect(seen).toEqual([first,first,renewal]);
  expect([state.sent,state.signatures]).toEqual([1,1]);
  expect(await renew(proof('confirm',inputs))).toBe(403);
  expect((await rpc('continue-email',{proof:renewal,code:state.code})).status).toBe(403);
});

it('rejects crossed and expired renewals even if a valid new proof finishes late',async()=>{
  const release=new ChallengeRelease();
  const {env,approved,pins,proof}=await setup();
  let now=at;
  const id=crypto.randomUUID(), challenge=opaque();
  const action:Action={operation:'resume',purpose:'email.connect',issuer:word('a',40),challenge};
  const active={action,profile:pins.profile,request:approved,proof:'initial'};
  const {run,close}=release.open(id,active,()=>now);
  expect(()=>release.open(id,active,()=>now)).toThrow();
  const pending=release.renew(id,proof('resume',{challenge}),env.AUTHORITY);
  expect(await release.renew(id,proof('resume',{challenge}),env.AUTHORITY)).toBe(false);
  expect(await pending).toBe(true);
  const late=release.renew(id,proof('resume',{challenge}),env.AUTHORITY);
  now+=120000;
  expect(await late).toBe(false);
  expect(()=>run.proof()).toThrow();
  close();
});
