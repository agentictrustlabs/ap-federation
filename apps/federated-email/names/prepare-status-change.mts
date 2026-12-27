#!/usr/bin/env tsx
// Prepare one status change for the issuer's account to sign: suspend, reinstate or revoke.
//
//   npx tsx names/prepare-status-change.mts --issuer <eip155:chain:account> --credential <file with the vc+jwt> --action suspend|reinstate|revoke \
//     --mandate <0x digest of the issuer's grant for this type> --revision <changes so far> \
//     --reason <file> --evidence <file> --out <new command file>
//
// It reads local files only. It sends nothing, holds no key and asks for no signature: it writes the command, prints what
// is to be signed, and stops. The reason and evidence stay with the operator; the command names their digests.
// The signature is the issuer account's own custodian's. It is good for 15 minutes from `at`.
import {readFileSync,writeFileSync} from 'node:fs';
import {decodeJwt} from 'jose';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import {hashMessage,type Hex} from 'viem';
import {changeHash,changeSignedForSeconds,changeTypedData,statusCommand} from '../src/status-change.ts';

const args=process.argv.slice(2);
const value=(name:string)=>{
  const i=args.indexOf('--'+name),v=i<0?undefined:args[i+1];
  if(!v||v.startsWith('--')){console.error('missing --'+name);process.exit(2);}
  return v;
};
const document=decodeJwt(readFileSync(value('credential'),'utf8').trim()) as Record<string,any>;
const text=(name:string)=>{
  const body=readFileSync(value(name),'utf8');
  if(!body.trim()){console.error('--'+name+' is empty');process.exit(2);}
  return credentialDigestOf({[name]:body}) as Hex;
};
const issuer=value('issuer'),revision=value('revision');
if(!String(document.issuer).endsWith(':a:'+issuer.split(':')[2])||!/^\d+$/.test(revision)){
  console.error('the credential names another issuer, or --revision is not a count');process.exit(2);}
const command=statusCommand({issuer,actor:issuer,credentialDigest:credentialDigestOf(document),
  policyDigest:document.credentialProfile?.policyDigest,action:value('action'),mandateDigest:value('mandate'),
  evidenceDigest:text('evidence'),reasonRef:text('reason'),operationId:credentialDigestOf({operation:crypto.randomUUID()}),
  expectedRevision:Number(revision),at:Math.floor(Date.now()/1000)});
const digest=changeHash(command);
writeFileSync(value('out'),JSON.stringify(command,null,2)+'\n',{flag:'wx',mode:0o600});
console.log(JSON.stringify(changeTypedData(command),(_,v)=>typeof v==='bigint'?v.toString():v,2));
console.log('\nEIP-712 digest                         '+digest);
console.log('the same digest as a personal message  '+hashMessage({raw:digest}));
console.log('signer                                 the custodian of '+issuer);
console.log('signature accepted until               '+new Date((command.at+changeSignedForSeconds)*1000).toISOString());
console.log('\nNot signed and not sent.');
