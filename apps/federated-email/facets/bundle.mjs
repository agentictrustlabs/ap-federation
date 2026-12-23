import {bundlePrivate} from '../bundle-private.mjs';
await bundlePrivate(import.meta.url,'FACETS',async modulePath=>{
  const privacy=await modulePath('privacy-credentials',['verifyIssuerKeyBinding','issuerKeyFacetValidAt']);
  const attestations=await modulePath('attestations',['computeAttestationUid','verifyAnchoredCredential','isAttestationValid']);
  const trust=await modulePath('issuer-trust',['readAgentType']);
  return `import {facetWorker} from '../src/facet-worker.ts';
    import {verifyIssuerKeyBinding,issuerKeyFacetValidAt} from ${privacy};
    import {computeAttestationUid,verifyAnchoredCredential,isAttestationValid} from ${attestations};
    import {readAgentType} from ${trust};
    export default facetWorker({verifyIssuerKeyBinding,issuerKeyFacetValidAt,
      computeAttestationUid,verifyAnchoredCredential,isAttestationValid,readAgentType});`;
});
