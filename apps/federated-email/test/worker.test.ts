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
import front from '../src/index.js';

const databases:DatabaseSync[]=[];
afterEach(()=>{for(const d of databases.splice(0)) d.close();});
const word=(c:string,n=64):Hex=>('0x'+c.repeat(n)) as Hex;
const opaque=()=>crypto.randomUUID();
const at=Date.now();

async function setup() {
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
  const state={allow:true,grant:true,version:approved.mailboxVersion,mailbox:'holder@example.invalid',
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
      async workload(access){return {...access,token:'synthetic',expiresAt:at+state.authorityTokenLifetime};},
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
    const binding=emailWorker(env,storage,()=>at);
    const res=await binding.fetch(new Request('https://issuers.internal/'+op,{method:'POST',
      headers:{'content-type':'application/json'},body:JSON.stringify({proof:handle,...input})}));
    expect(res.headers.get('cache-control')).toBe('no-store');
    return await res.json() as Record<string,string>;
  }
  return {post,proof,state,approved,pins,env,row,db};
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
