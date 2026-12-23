// A reviewed Core checkout may be bundled in memory for interoperability
// checks. Only the locked, published package surface may emit the deploy file.
import {readFileSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';

export async function bundlePrivate(location,name,source){
  const here=dirname(fileURLToPath(location));
  const require=createRequire(import.meta.url);
  const {build}=require(require.resolve('esbuild',{paths:[dirname(require.resolve('wrangler'))]}));
  const json=path=>JSON.parse(readFileSync(path,'utf8'));
  const args=process.argv.slice(2);
  const candidate=args.length===2&&args[0]==='--check-core'&&args[1];
  const checkLock=args.length===1&&args[0]==='--check-lock';
  if(!candidate&&!checkLock&&args.length)throw Error('Pass no arguments, --check-lock or --check-core <built checkout>');
  const emit=!candidate&&!checkLock;
  const out=join(here,'dist/worker.mjs');
  if(emit)rmSync(out,{force:true});
  const modulePath=async(name,expected)=>{
    const id='@agenticprimitives/'+name;
    let source;
    if(candidate)source=resolve(candidate,'packages',name,'dist/index.js');
    else {
      const version=json(join(here,'../../../agentic.lock.json')).packages[id];
      if(!version || json(join(here,'../package.json')).dependencies[id]!==version ||
        json(join(here,'../node_modules',id,'package.json')).version!==version)
        throw Error('Missing locked Core dependency for private issuer Worker. Run ap upgrade after release.');
      source=fileURLToPath(import.meta.resolve(id));
    }
    const api=await import(pathToFileURL(source).href);
    if(expected.some(key=>typeof api[key]!=='function'))throw Error('Missing Core issuer exports');
    return JSON.stringify(source);
  };
  const contents=await source(modulePath);
  const result=await build({stdin:{contents,resolveDir:here,loader:'ts'},external:['cloudflare:workers','node:*'],
    write:false,bundle:true,format:'esm',platform:'browser',target:'es2022',minify:true});
  if(emit) {
    mkdirSync(dirname(out),{recursive:true});
    writeFileSync(out,result.outputFiles[0].contents,{flag:'wx'});
  }
  console.log('Private '+name+' Worker',candidate?'checked in memory':checkLock?'verified from lock':'built from lock',result.outputFiles[0].contents.length,'bytes');
}
