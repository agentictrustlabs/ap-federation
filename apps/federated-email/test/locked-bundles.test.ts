import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {expect,it} from 'vitest';

it.each(['trust','vault','facets'])('checks the %s release bundle against the installed product lock',name=>{
  const bundle=fileURLToPath(new URL('../'+name+'/bundle.mjs',import.meta.url));
  const result=execFileSync(process.execPath,[bundle,'--check-lock'],{encoding:'utf8',timeout:45_000});
  expect(result).toContain('verified from lock');
},50_000);
