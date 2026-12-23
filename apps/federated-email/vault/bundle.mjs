import {bundlePrivate} from '../bundle-private.mjs';
await bundlePrivate(import.meta.url,'VAULT',async modulePath=>{
  const vault=await modulePath('vault',['sealEnvelope','openEnvelope']);
  const vc=await modulePath('verifiable-credentials',['createCredentialStatusHistory','credentialStatusHead','restoreCredentialStatusSlots']);
  return `import {useCore} from '../src/vault-worker.ts';
    import {sealEnvelope,openEnvelope} from ${vault};
    import {createCredentialStatusHistory,credentialStatusHead,restoreCredentialStatusSlots} from ${vc};
    useCore({sealEnvelope,openEnvelope,createCredentialStatusHistory,credentialStatusHead,restoreCredentialStatusSlots});
    export {default,IssuerRecords,IssuerState,StatusSource} from '../src/vault-worker.ts';`;
});
