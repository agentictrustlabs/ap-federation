import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

// CI loads the actual installed release. An optional local run can compare
// the same interfaces with a trusted candidate without editing a product pin.
export function loadCore(name:'issuer-trust'|'privacy-credentials'|'verifiable-credentials'|'vault'|'attestations'){
  const source=process.env.AP_ISSUER_CORE;
  return source ? import(pathToFileURL(resolve(source,'packages',name,'dist/index.js')).href)
    : import('@agenticprimitives/'+name);
}
