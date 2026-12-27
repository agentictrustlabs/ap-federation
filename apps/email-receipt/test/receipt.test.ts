import {it,expect} from 'vitest';
import {SignJWT,exportJWK,generateKeyPair} from 'jose';
import receipt from '../src/index.js';

it('verifies only the exact connection at a separately pinned holder binding',async()=>{
  const key=await generateKeyPair('ES256');
  const {kty,crv,x,y}=await exportJWK(key.publicKey);
  const did='did:web:email.example.invalid:a:0x'+'1'.repeat(40);
  const kid=did+'#connect';
  const pin={did,kid,publicKeyJwk:{kty,crv,x,y}};
  const now=Math.floor(Date.now()/1000);
  const expected={
    origin:'https://estate.example.invalid',estate:'cedar',audience:'0x'+'2'.repeat(40),
    receiptRef:crypto.randomUUID(),offerRef:crypto.randomUUID(),request:crypto.randomUUID(),
    holder:crypto.randomUUID(),challenge:crypto.randomUUID(),mailboxVersion:crypto.randomUUID(),
  };
  const {receiptRef:jti,holder:sub,audience:aud,...rest}=expected;
  const jwt=await new SignJWT({jti,sub,aud,...rest,purpose:'email.connect',iss:did,iat:now,exp:now+240})
    .setProtectedHeader({typ:'ap-email-connection+jwt',alg:'ES256',kid}).sign(key.privateKey);
  const check=(body:object,p:object=pin,path='/verify-receipt')=>receipt.fetch(
    new Request('https://issuers.internal'+path,{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify(body)}),{EMAIL_RECEIPT_PIN:JSON.stringify(p)});
  const accepted=await check({jwt,expected});
  expect(accepted.headers.get('cache-control')).toBe('no-store');
  expect(await accepted.json()).toEqual({verified:true});
  expect((await check({jwt,expected:{...expected,mailboxVersion:crypto.randomUUID()}})).status).toBe(403);
  expect((await check({jwt,expected},{...pin,kid:did+'#other'})).status).toBe(403);
  expect((await check({jwt,expected},{})).status).toBe(503);
  expect((await check({jwt,expected},pin,'/offer')).status).toBe(403);
});
