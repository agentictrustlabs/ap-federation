import {base64url} from 'jose';
import {expect} from 'vitest';
import {issuerWrapper} from '../src/issuer-envelopes.js';

// Test service stores temporary data keys indexed by random opaque handles.
// The production AP envelope and key-custody client both run unchanged.
export function dataKeys(issuer:string,at:number,station:'email'|'names'='email') {
  const keyId=crypto.randomUUID(),tenantId=station==='names'?'commons-names-vault-v1':'commons-email-vault-v1';
  const table=new Map<string,{key:string;context:string}>();
  let calls=0,mints=0;
  const clock={at};
  const state={keyId,level:'CVM_WRAPPED',tokenUntil:at+10_000,redirect:false};
  const provider=issuerWrapper(issuer,keyId,{
    async workload(request){
      expect(request.tenantId).toBe(tenantId);
      expect(request.purpose).toBe('vault-kek:'+issuer.split(':')[2]);
      mints++;
      return {...request,token:'only-'+request.operation,expiresAt:state.tokenUntil};
    },
  },{async fetch(req){
    calls++;
    expect(new URL(req.url).origin).toBe('https://email-kms.agenticprimitives.net');
    expect(req.redirect).toBe('manual');
    expect(req.headers.get('x-akcs-tenant-id')).toBe(tenantId);
    if(state.redirect)return new Response(null,{status:302,headers:{location:'https://wrong.invalid'}});
    const body=await req.json() as {wrappedDataKey:string;aadContext:object;purpose:string};
    const context=JSON.stringify(body.aadContext);
    const reply={keyId:state.keyId,keyVersion:1,protectionLevel:state.level};
    if(req.url.endsWith('/generate')){
      expect(req.headers.get('authorization')).toBe('Bearer only-data-key-generate');
      expect(body.purpose).toBe('vault-kek:'+issuer.split(':')[2]);
      const key=base64url.encode(crypto.getRandomValues(new Uint8Array(32)));
      const token=base64url.encode(crypto.getRandomValues(new Uint8Array(48)));
      table.set(token,{key,context});
      return Response.json({...reply,plaintextDataKey:key,wrappedDataKey:token});
    }
    expect(req.url.endsWith('/unwrap')).toBe(true);
    expect(req.headers.get('authorization')).toBe('Bearer only-data-key-unwrap');
    const entry=table.get(body.wrappedDataKey);
    if(!entry||entry.context!==context)return Response.json({},{status:403});
    return Response.json({...reply,plaintextDataKey:entry.key});
  }},()=>clock.at,station);
  return {state,keyId,provider,calls:()=>calls,mints:()=>mints,clock};
}
