// A change to a credential this issuer already issued: suspend, reinstate or
// revoke. The issuer's own account signs the exact command. The command names
// the issuer, credential, policy, mandate, revision and time, so a signature
// answers for one step of one credential and for nothing else.
import {hashTypedData,type Address,type Hex} from 'viem';

export interface StatusCommand {
  issuer:string;credentialDigest:Hex;policyDigest:Hex;action:'suspend'|'reinstate'|'revoke';
  /** Always the issuer itself. No other account can be named. */
  actor:string;
  /** The issuer's grant for this credential type: the reason it may speak about it. */
  mandateDigest:Hex;evidenceDigest:Hex;reasonRef:Hex;operationId:Hex;
  /** How many changes this credential has had. A signature for another count is refused. */
  expectedRevision:number;
  /** Seconds. The signature is accepted for `changeSignedForSeconds` after this. */
  at:number;
}
export const changeSignedForSeconds=900;
const word=(name:string)=>({name,type:'bytes32'} as const),text=(name:string)=>({name,type:'string'} as const),
  count=(name:string)=>({name,type:'uint256'} as const);
export const changeTypes={CredentialStatusChange:[text('issuer'),word('credentialDigest'),word('policyDigest'),text('action'),
  text('actor'),word('mandateDigest'),word('evidenceDigest'),word('reasonRef'),word('operationId'),count('expectedRevision'),count('at')]} as const;
const keys=changeTypes.CredentialStatusChange.map(f=>f.name).sort().join(' ');
const hash=(s:unknown)=>typeof s==='string'&&/^0x(?!0{64}$)[0-9a-f]{64}$/.test(s);
const whole=(n:unknown)=>Number.isSafeInteger(n)&&(n as number)>=0;

/** The exact shape and nothing beside it. Core judges the transition. */
export function statusCommand(input:unknown):StatusCommand {
  const c=input as StatusCommand;
  if(!c||typeof c!=='object'||Object.keys(c).sort().join(' ')!==keys||
    !/^eip155:[1-9]\d{0,15}:0x(?!0{40}$)[0-9a-f]{40}$/.test(String(c.issuer))||c.actor!==c.issuer||
    !['suspend','reinstate','revoke'].includes(c.action)||!whole(c.expectedRevision)||!whole(c.at)||
    ![c.credentialDigest,c.policyDigest,c.mandateDigest,c.evidenceDigest,c.reasonRef,c.operationId].every(hash))
    throw Error('invalid_status_command');
  return structuredClone(c);
}
export function changeTypedData(command:StatusCommand) {
  const [,chain,account]=command.issuer.split(':');
  return {domain:{name:'Agentic Primitives credential status',version:'1',chainId:Number(chain),verifyingContract:account as Address},
    types:changeTypes,primaryType:'CredentialStatusChange' as const,
    message:{...command,expectedRevision:BigInt(command.expectedRevision),at:BigInt(command.at)}};
}
export const changeHash=(command:StatusCommand):Hex=>hashTypedData(changeTypedData(command));

export interface ChangeApproval {hash:Hex;/** Seconds. */freshUntil:number}
export interface ChangeApprover {
  /** Null unless the issuer's account accepts this signature at a final block. */
  approvesStatusChange(command:StatusCommand,signature:Hex):Promise<ChangeApproval|null>;
}
export type ChangeReply=
  | {state:'recorded'|'duplicate';sequence:number;revision:number;status:'valid'|'suspended'|'revoked'}
  | {state:'refused';reason:string};
