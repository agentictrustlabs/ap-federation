// Candidate browser ceremony only. The browser and holder never receive
// signing keys. The issuer uses the normal Worker and AKCS client over a
// local test transport, with a dedicated signer for this fixture instance.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import type {coreFixture} from '../../../packages/federated-email/test/real-core.mts';
import {createConnectReceiptBinding, type TemporarySql} from '@ap-federation/federated-email';
import {emailWorker,type Services,type EmailPins} from '../src/worker.js';
import {emailVaultOperator} from '../src/vault.js';
import {testCustodian} from './test-custodian.js';

export async function interactiveIssuer(f:Awaited<ReturnType<typeof coreFixture>>,
    authority: Services['AUTHORITY'], deliver:(address:string,code:string)=>void) {
  const hsm=testCustodian();
  const profile=f.config.profiles.EmailVerified;
  profile.publicKeyJwk=hsm.jwk;
  const previous=f.config.custody.signCredential;
  f.config.custody.signCredential=async (issuer,keyId,message,release)=>{
    if (issuer!==profile.account) return previous(issuer,keyId,message,release);
    assert.equal(keyId,profile.keyId);
    assert.equal(release.audience,'test-list');
    assert.equal(release.evidenceToken,'test-only');
    return hsm.signList(message);
  };
  const storage:TemporarySql={
    sql:{exec(query,...args) {const rows=f.db.prepare(query).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn) {
      f.db.exec('BEGIN IMMEDIATE');
      try {const result=fn();f.db.exec('COMMIT');return result;}
      catch(e){f.db.exec('ROLLBACK');throw e;}
    },
  };
  const pins:EmailPins={
    profile,receipt:f.config.emailReceipt,from:'verification@example.invalid',
    akcs:{tenantId:'email',keyId:'issuance',baseUrl:'https://keys.example.invalid'},
  };
  const now=()=>f.state.time;
  const releases=new Map<string,string>();
  const env:Services={
    EMAIL_ISSUER:JSON.stringify(pins),AUTHORITY:authority,TRUST:f.config.core,
    ISSUER_VAULT:emailVaultOperator(profile,f.mail.store,async origin=>f.config.core.createCredentialStatusHistory(origin)),
    DELEGATION:{
      async workload(access){return {...access,token:'synthetic-worker',expiresAt:now()+30_000};},
      signConnection:(receipt,r)=>f.config.custody.signConnection(receipt,r),
      async issuanceEvidence(r,claims) {
        assert.equal(r.issuer,profile.account);
        assert.equal(claims.issuer_key_id,profile.keyId);
        const evidenceToken=crypto.randomUUID();
        releases.set(evidenceToken,claims.digest);
        return {audience:'email',evidenceToken};
      },
    },
    MAIL:{async send(message){
      const code=message.text.match(/\b\d{8}\b/)?.[0];
      assert.ok(code);
      f.state.code=code;
      await deliver(message.to,code);
    }},
    AKCS:{async fetch(request){
      assert.equal(request.redirect,'manual');
      assert.equal(request.headers.get('authorization'),'Bearer synthetic-worker');
      assert.equal(request.headers.get('x-akcs-tenant-id'),'email');
      const response={protectionLevel:'CVM_WRAPPED',publicKeyJwk:{...hsm.jwk,kid:'synthetic-issuer'}};
      if(request.url===pins.akcs.baseUrl+'/v1/keys/issuance/public-key') return Response.json(response);
      assert.equal(request.url,pins.akcs.baseUrl+'/v1/keys/issuance/sign');
      const body=await request.text();
      assert.equal(request.headers.get('x-akcs-body-sha256'),createHash('sha256').update(body).digest('base64url'));
      const {digest,signingPurpose,authority:grant}=JSON.parse(body);
      assert.equal(signingPurpose,'ES256_ISSUE_SHA256');
      assert.equal(grant.audience,'email');
      assert.equal(releases.get(grant.evidenceToken),digest);
      assert.ok(releases.delete(grant.evidenceToken));
      f.state.signed++;
      const signature=hsm.signReleasedDigest(digest);
      return Response.json({...response,signatureEncoding:'RS_64',signature:'0x'+Buffer.from(signature).toString('hex')});
    }},
  };
  return {issuers:emailWorker(env,storage,now),receipts:createConnectReceiptBinding(pins.receipt,now)};
}
