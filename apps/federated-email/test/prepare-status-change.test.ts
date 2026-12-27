import {execFileSync,spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {expect,it} from 'vitest';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import {changeHash,statusCommand} from '../src/status-change.js';

it('prepares the exact command to sign, and neither signs nor sends it',()=>{
  const dir=mkdtempSync(join(tmpdir(),'status-change-')),file=(n:string,body:string)=>{writeFileSync(join(dir,n),body);return join(dir,n);};
  const word=(c:string,n=64)=>'0x'+c.repeat(n),issuer='eip155:41:'+word('a',40);
  const document={issuer:'did:web:names.example.invalid:a:'+word('a',40),credentialProfile:{policyDigest:word('c')},credentialSubject:{name:'sample.me'}};
  const part=(o:object)=>Buffer.from(JSON.stringify(o)).toString('base64url');
  const script=fileURLToPath(new URL('../names/prepare-status-change.mts',import.meta.url));
  const args=(extra:string[])=>['--import','tsx',script,'--credential',file('vc.jwt',part({alg:'ES256'})+'.'+part(document)+'.c2ln'),'--action','revoke',
    '--mandate',word('f'),'--revision','0','--reason',file('reason','The name was sold.'),'--evidence',file('evidence','ticket 7'),...extra];
  try {
    const out=join(dir,'command.json');
    const said=execFileSync(process.execPath,args(['--issuer',issuer,'--out',out]),{encoding:'utf8'});
    const command=statusCommand(JSON.parse(readFileSync(out,'utf8')));
    expect(command).toMatchObject({issuer,actor:issuer,action:'revoke',credentialDigest:credentialDigestOf(document),policyDigest:word('c')});
    expect(said).toContain(changeHash(command));
    expect(said).toContain('Not signed and not sent.');
    for(const secret of ['The name was sold.','ticket 7','sample.me'])expect(said).not.toContain(secret);
    // Never overwrites a command that may already be with the signer; refuses another issuer's credential.
    expect(spawnSync(process.execPath,args(['--issuer',issuer,'--out',out])).status).not.toBe(0);
    expect(spawnSync(process.execPath,args(['--issuer','eip155:41:'+word('b',40),'--out',join(dir,'other.json')])).status).toBe(2);
  }finally{rmSync(dir,{recursive:true});}
},30_000);
