import {bundlePrivate} from '../bundle-private.mjs';
await bundlePrivate(import.meta.url,'TRUST',async modulePath=>{
  const trust=await modulePath('issuer-trust',['readAgentType','resolveProtectedRole','protectedRoleAnchor']);
  const vc=await modulePath('verifiable-credentials',['checkIssuanceProfile']);
  return `import {issuerTrustWorker} from '../src/issuer-trust-worker.ts';
    import {readAgentType,resolveProtectedRole,protectedRoleAnchor} from ${trust};
    import {checkIssuanceProfile} from ${vc};
    export default issuerTrustWorker({checkIssuanceProfile,readAgentType,resolveProtectedRole,protectedRoleAnchor});`;
});
