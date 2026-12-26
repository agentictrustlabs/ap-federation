// Synthetic principals, an in-memory transactional vault and throwaway,
// non-exportable signing keys. Nothing here contacts a chain, KMS or inbox.
import { DatabaseSync } from 'node:sqlite';
import { CompactSign, exportJWK } from 'jose';
import {
  createFederatedIssuers, createIssuerVault, createIssuerBinding, createConnectReceiptBinding,
  MailboxChallenges, type Hex, type Claim, type EmailRequest, type NameRequest, type IssuerConfig,
  type IssuerCore, type IssuerProfile, type IssuerTransaction, type Registration,
} from '../src/index.js';

export const at = 1_798_000_000_000;
export const hex = (symbol:string,n=64):Hex => ('0x'+symbol.repeat(n)) as Hex;
const opaque = (s:string) => s.padEnd(32,'-');
const pair = async () => {
  const key = await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  const { kty,crv,x,y } = await exportJWK(key.publicKey);
  return { privateKey:key.privateKey, jwk:{kty,crv,x,y} };
};
type Allocator = Parameters<typeof createIssuerVault>[3];
export function vault() {
  const rows = new Map<string,object>();
  let queue = Promise.resolve();
  const state = { status:'valid' as 'valid'|'suspended'|'revoked'|'unknown', failOn:'', loseReply:false };
  const store = {
    async transaction<T>(work:(tx:IssuerTransaction)=>Promise<T>):Promise<T>{
      const commit = queue.then(async ()=>{
        const staged = structuredClone(rows);
        const result = await work({
          read:async key=>staged.get(key) ?? null,
          async create(key,value) {
            if (staged.has(key) || (state.failOn && key.startsWith(state.failOn))) throw Error('transaction refused');
            staged.set(key,value);
          },
          allocated:async ()=>false,
        });
        rows.clear();
        for (const [key,value] of staged) rows.set(key,structuredClone(value));
        if (state.loseReply && [...rows.keys()].some(k=>k.startsWith('credential.issued:'))) {
          state.loseReply=false;
          throw Error('lost response');
        }
        return structuredClone(result);
      });
      queue = commit.then(()=>{},()=>{});
      return commit;
    },
    async status(){return state.status;},
  };
  return {rows,state,store};
}

interface Options {
  core: IssuerCore & Allocator;
  registration?: Registration;
  configure?(type:Exclude<Claim,'EstateMember'>,profile:IssuerProfile):Promise<void>;
}
export async function fixture(opt:Options) {
  const db = new DatabaseSync(':memory:');
  const keys = {EmailVerified:await pair(), NameRegistered:await pair(), receipt:await pair()};
  const mail = vault(), names = vault();
  const state = { time:at, active:true, receiptFail:false, code:'', signed:0, receiptCount:0 };
  const request:EmailRequest = {
    subject:'eip155:44:'+hex('7',40), request:opaque('private'), holder:opaque('pairwise'),
    estate:'first', origin:'https://first.example', audience:hex('8',40), validUntil:at+3_600_000,
    mailboxVersion:opaque('v1'), limits:{source:opaque('src'),holder:opaque('person'),destination:opaque('dst')},
  };
  const name:NameRequest = { subject:request.subject, request:hex('9'), holder:request.holder, estate:request.estate,
    origin:request.origin, audience:request.audience, validUntil:request.validUntil, operationId:hex('9'),
    quoteDigest:hex('a'), name:'sample.me' };
  const purchase = {operationId:name.operationId, quoteDigest:name.quoteDigest, subject:name.subject, registration:
    opt.registration ?? {chainId:1,name:name.name,registry:hex('3',40),owner:hex('6',40),epoch:0n,
      blockNumber:11n,blockHash:hex('b'),transactionHash:hex('c'),logIndex:1}};
  async function profile(type:Exclude<Claim,'EstateMember'>,n:string):Promise<IssuerProfile> {
    const host = 'issuer'+n+'.example.invalid';
    const p:IssuerProfile = {
      account:'eip155:1:'+hex(n,40), did:'did:web:'+host+':a:'+hex(n,40), typeId:'https://catalog.example.invalid/'+type,
      context:{holder:'https://catalog.example.invalid/holder'}, keyId:'issuer-key:vc-jose:example-'+n,
      publicKeyJwk:keys[type].jwk, pins:{definitionDigest:hex('d'),policyDigest:hex('e')},
      frameworkDigest:hex('f'), rootDigest:hex('4'), lifetimeSeconds:86400,
      revocationList:'https://'+host+'/status/revocation', suspensionList:'https://'+host+'/status/suspension', tokenList:'token',
    };
    await opt.configure?.(type,p);
    return p;
  }
  const profiles = {EmailVerified:await profile('EmailVerified','1'), NameRegistered:await profile('NameRegistered','2')};
  const did = profiles.EmailVerified.did;
  const pin = {did,kid:did+'#connection',publicKeyJwk:keys.receipt.jwk};
  const now = ()=>state.time;
  const cfg:IssuerConfig<string> = {
    now,profiles, core:opt.core, emailReceipt:pin,
    challenges:new MailboxChallenges({
      sql:{exec(query,...args) {const rows=db.prepare(query).all(...args);return {toArray:()=>rows};}},
      transactionSync(fn) {
        db.exec('BEGIN IMMEDIATE');
        try {const result=fn(); db.exec('COMMIT');return result;}
        catch(e){db.exec('ROLLBACK'); throw e;}
      },
    }),
    vaults:{
      EmailVerified:createIssuerVault(mail.store, profiles.EmailVerified.account,'token',opt.core),
      NameRegistered:createIssuerVault(names.store, profiles.NameRegistered.account,'token',opt.core),
    },
    async authorize(proof,action) {
      if (proof!==action.operation) return null;
      return action.purpose==='email.connect'?request:name;
    },
    async sendCode(version,code) { if(version===request.mailboxVersion) state.code=code; },
    async settled(){return purchase;},
    async current(){return state.active;},
    custody:{
      async signConnection(receipt) {
        state.receiptCount++;
        if (state.receiptFail) throw Error('disabled');
        return new CompactSign(new TextEncoder().encode(JSON.stringify(receipt.payload)))
          .setProtectedHeader(receipt.header).sign(keys.receipt.privateKey);
      },
      async issuanceEvidence(){return {evidenceToken:'test-only', audience:'custody'};},
      async signCredential(issuer,keyId,bytes,release) {
        const type = issuer===profiles.EmailVerified.account?'EmailVerified':'NameRegistered';
        if (profiles[type].keyId!==keyId || release.evidenceToken!=='test-only') throw Error('wrong key');
        state.signed++;
        return new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},keys[type].privateKey,new Uint8Array(bytes)));
      },
    },
  };
  const make = ()=>createFederatedIssuers(cfg);
  return {service:make(),make, config:cfg, binding:createIssuerBinding(cfg),
    connect:createConnectReceiptBinding(pin,now), db,state,mail,names,request,name,purchase,pin};
}
