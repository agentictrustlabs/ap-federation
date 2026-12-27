// Test fixture only. No caller can retrieve the synthetic signer's scalar.
import {p256} from '@noble/curves/nist.js';
import {createHash} from 'node:crypto';

export function testCustodian() {
  const keys=p256.keygen();
  const point=p256.getPublicKey(keys.secretKey,false);
  const b64=(a:Uint8Array)=>Buffer.from(a).toString('base64url');
  const jwk={kty:'EC',crv:'P-256',x:b64(point.subarray(1,33)),y:b64(point.subarray(33))};
  const sign=(hash:Uint8Array)=>p256.sign(hash,keys.secretKey,{prehash:false,lowS:true});
  return {
    jwk,
    signReleasedDigest:(digest:string)=>sign(Buffer.from(digest.slice(2),'hex')),
    signList:(message:Uint8Array)=>sign(createHash('sha256').update(message).digest()),
  };
}
