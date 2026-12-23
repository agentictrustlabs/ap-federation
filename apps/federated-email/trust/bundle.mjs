// A reviewed Core checkout may be bundled in memory for interoperability
// checks. Only the locked, published package surface may emit the deploy file.
import {readFileSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';

const here=dirname(fileURLToPath(import.meta.url));
const require=createRequire(import.meta.url);
const {build}=require(require.resolve('esbuild',{paths:[dirname(require.resolve('wrangler'))]}));
const json=path=>JSON.parse(readFileSync(path,'utf8'));
const args=process.argv.slice(2);
const candidate=args.length===2&&args[0]==='--check-core'&&args[1];
if(!candidate&&args.length)throw Error('Pass no arguments or --check-core <built checkout>');
const out=join(here,'dist/worker.mjs');
if(!candidate)rmSync(out,{force:true});
const modulePath=async(name,expected)=>{
  const id='@agenticprimitives/'+name;
  let source;
  if(candidate)source=resolve(candidate,'packages',name,'dist/index.js');
  else {
    const version=json(join(here,'../../../agentic.lock.json')).packages[id];
    if(!version || json(join(here,'../package.json')).dependencies[id]!==version ||
      json(join(here,'../node_modules',id,'package.json')).version!==version)
      throw Error('Missing locked Core dependency for issuer trust. Run ap upgrade after release.');
    source=fileURLToPath(import.meta.resolve(id));
  }
  const api=await import(pathToFileURL(source).href);
  if(expected.some(key=>typeof api[key]!=='function'))throw Error('Missing Core trust exports');
  return JSON.stringify(source);
};
const trust=await modulePath('issuer-trust',['readAgentType','resolveProtectedRole','protectedRoleAnchor']);
const vc=await modulePath('verifiable-credentials',['checkIssuanceProfile']);
const contents=`import {issuerTrustWorker} from '../src/issuer-trust-worker.ts';
  import {readAgentType,resolveProtectedRole,protectedRoleAnchor} from ${trust};
  import {checkIssuanceProfile} from ${vc};
  export default issuerTrustWorker({checkIssuanceProfile,readAgentType,resolveProtectedRole,protectedRoleAnchor});`;
const result=await build({stdin:{contents,resolveDir:here,loader:'ts'},external:['cloudflare:workers','node:*'],
  write:false,bundle:true,format:'esm',platform:'browser',target:'es2022',minify:true});
if(!candidate) {
  mkdirSync(dirname(out),{recursive:true});
  writeFileSync(out,result.outputFiles[0].contents,{flag:'wx'});
}
console.log('Private TRUST Worker',candidate?'checked in memory':'built from lock',result.outputFiles[0].contents.length,'bytes');
