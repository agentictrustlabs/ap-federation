import assert from 'node:assert/strict';
import { coreFixture } from './real-core.mts';
const {AP_ISSUER_CORE,AP_ISSUER_STUDIO} = process.env;
if (!AP_ISSUER_CORE || !AP_ISSUER_STUDIO) throw Error('Set AP_ISSUER_CORE and AP_ISSUER_STUDIO to the candidate source roots.');
const f=await coreFixture(AP_ISSUER_CORE,AP_ISSUER_STUDIO);
try {
  const {service,mail,controls,name,state,readers,vc}=f;
  const {challenge}=await service.send('send');
  assert.ok(state.code);
  const sent=await service.confirm('confirm',challenge,state.code);
  assert.equal(sent.state,'recorded');
  const registered=await service.registered('registered',name.operationId);
  assert.equal(registered.state,'recorded');
  for (const row of [sent,registered]) {
    const offer=await service.offer('offer',row.offerRef);
    const expectedIssuerDid=f.config.profiles[offer.type].did;
    const result=await vc.verifyVcJwt(offer.credential,{...readers,expectedIssuerDid,nowMs:state.time});
    assert.equal(result.valid,true,result.reason);
    assert.equal(result.statusChecked,true);
    assert.equal(result.credential.holder,f.request.subject);
    assert.deepEqual(result.credential.credentialSubject,row===sent?{mailboxVerified:true}:{name:name.name,epoch:0});
  }
  const {credential}=await service.offer('offer',sent.offerRef);
  const expectedIssuerDid=f.config.profiles.EmailVerified.did;
  // The signed revision and Token Status List use whole Unix seconds. Each
  // Bitstring Status List must stay inside the same interval on any browser tick.
  const initial=state.time, second=Math.floor(initial/1000)*1000;
  const {revocationList,suspensionList}=f.config.profiles.EmailVerified;
  for(const millis of [0,1,999]) {
    state.time=second+millis;
    for(const url of [revocationList,suspensionList]) {
      const jwt=await readers.fetchStatusList(url);
      const payload=JSON.parse(Buffer.from(jwt.split('.')[1]!,'base64url').toString('utf8'));
      assert.equal(Date.parse(payload.validFrom),second-1000);
      assert.equal(Date.parse(payload.validUntil),second+60_000);
    }
  }
  state.time=initial;
  for(const status of ['suspended','valid','revoked'] as const) {
    mail.state.status=status;
    const checked=await vc.verifyVcJwt(credential,{...readers,expectedIssuerDid,nowMs:state.time});
    assert.equal(checked.status,status);
    if (status!=='valid') await assert.rejects(service.offer('offer',sent.offerRef));
  }
  controls.current=false;
  await assert.rejects(service.offer('offer',registered.offerRef));
  controls.current=true;
  controls.bound=false;
  assert.equal((await service.registered('registered',name.operationId)).state,'refused');
  controls.bound=true;
  controls.granted=false;
  await assert.rejects(service.offer('offer',registered.offerRef));
  console.log('Federated issuers verified both candidate profiles, signed status, grant suspension and current owner binding.');
} finally {f.db.close();}
