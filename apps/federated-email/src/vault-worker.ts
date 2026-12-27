import {PublicationWindows} from './publication-window.js';
import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';
import {issuerWrapper,type VaultKeys} from './issuer-envelopes.js';
import {opened} from './issuer-ledger.js';
import {createPrivateVault,type Ports,type VaultCore,type VaultPins,type VerifiedStatusHead} from './issuer-vault.js';
import type {Services} from './worker.js';
import type {ChangeReply,StatusCommand} from './status-change.js';

interface Environment extends Ports {
  /** Exactly one of the two. NAME_VAULT is the naming station's pins (spec 464). */
  EMAIL_VAULT?:string;
  NAME_VAULT?:string;
  RECORDS:DurableObjectNamespace<IssuerRecords>;
  VAULT_KEYS:VaultKeys;
  AKCS:Services['AKCS'];
}
type Vault=Services['ISSUER_VAULT'];
let core:VaultCore;
// Only the locked build entrypoint installs these exact Core exports.
export function useCore(locked:VaultCore){core=Object.freeze(locked);}

export class IssuerRecords extends DurableObject<Environment> {
  #publications=new PublicationWindows();
  // Memory of this one object. A restart opens everything through custody again.
  #opened=opened();
  async openPublication(){return this.#publications.open(()=>this.#vault().source.projection());}
  async guardPublication(id:string,action:'current'|'restore'){
    if(action!=='current'&&action!=='restore')throw Error('invalid_publication_read');
    return this.#publications.check(id,action);
  }
  async finishPublication(id:string) {
    const head=this.#publications.check(id,'finish');
    if(Array.isArray(head))return false;
    return this.#vault().source.authorizeRelease(head);
  }
  async closePublication(id:string){this.#publications.close(id);}
  #vault(){
    const pins=vaultPins(this.env);
    const wrapper=issuerWrapper(pins.profile.account,pins.keyId,this.env.VAULT_KEYS,this.env.AKCS,Date.now,
      pins.station==='names'?'names':'email');
    const {CONFIRMED,TRUST,PUBLISHED,REGISTRATIONS,AUTHORITY}=this.env;
    return createPrivateVault(pins,this.ctx.storage,core,wrapper,{CONFIRMED,TRUST,PUBLISHED,...(REGISTRATIONS?{REGISTRATIONS}:{}),
      ...(AUTHORITY?{AUTHORITY}:{}),
      background:work=>this.ctx.waitUntil(work),opened:this.#opened});
  }
  async read(...args:Parameters<Vault['read']>){return this.#vault().vault.read(...args);}
  async status(...args:Parameters<Vault['status']>){return this.#vault().vault.status(...args);}
  async ready(){return this.#vault().ready();}
  async reserve(...args:Parameters<Vault['reserve']>){return this.#vault().vault.reserve(...args);}
  async enroll(...args:Parameters<Vault['enroll']>){return this.#vault().vault.enroll(...args);}
  async initialize(...args:Parameters<Vault['createCredentialStatusHistory']>){
    return this.#vault().vault.createCredentialStatusHistory(...args);
  }
  async change(command:StatusCommand,signature:`0x${string}`){return this.#vault().change(command,signature);}
  async approved(digest:string){return this.#vault().current(digest);}
  async candidate(){return this.#vault().source.current();}
  async restore(head:VerifiedStatusHead){return this.#vault().source.restore(head);}
  async authorizeRelease(head:VerifiedStatusHead){return this.#vault().source.authorizeRelease(head);}
}
function vaultPins(env:Environment):VaultPins {
  const {EMAIL_VAULT:email,NAME_VAULT:names}=env;
  if(typeof email==='string'===(typeof names==='string'))throw Error('vault_unavailable');
  const pins:VaultPins=JSON.parse((email??names)!);
  // The setting's name and the pins must agree on the station.
  if((pins.station==='names')!==(typeof names==='string'))throw Error('vault_unavailable');
  return pins;
}
function records(env:Environment) {
  // A changed config must fail against existing ciphertext and pins. Never
  // silently create an empty second vault after a key or identity change.
  return env.RECORDS.get(env.RECORDS.idFromName(typeof env.NAME_VAULT==='string'?'name-issuer-v1':'email-issuer-v1'));
}
const unavailable=()=>new Response(null,{status:404});
async function confined<T>(work:()=>Promise<T>) {
  try{return await work();}catch{throw Error('vault_unavailable');}
}

export default class EmailVault extends WorkerEntrypoint<Environment> {
  async read(...args:Parameters<Vault['read']>){return confined(()=>records(this.env).read(...args));}
  async status(...args:Parameters<Vault['status']>){return confined(()=>records(this.env).status(...args));}
  /** A hint with no input and no answer. A failure is met by the write itself. */
  async ready(){await records(this.env).ready().catch(()=>undefined);}
  async reserve(...args:Parameters<Vault['reserve']>){return confined(()=>records(this.env).reserve(...args));}
  async enroll(...args:Parameters<Vault['enroll']>){return confined(()=>records(this.env).enroll(...args));}
  async createCredentialStatusHistory(...args:Parameters<Vault['createCredentialStatusHistory']>){
    return confined(()=>records(this.env).initialize(...args));
  }
  override async fetch(){return unavailable();}
}

export class IssuerState extends WorkerEntrypoint<Environment> {
  async current(digest:string){try{return await records(this.env).approved(digest);}catch{return null;}}
  override async fetch(){return unavailable();}
}

/**
 * The operator's one act on an issued credential. No Worker is bound to this
 * entrypoint and it has no route. The command carries its own authority: the
 * signature of the issuer's account, checked by TRUST at a final block.
 */
export class StatusChange extends WorkerEntrypoint<Environment> {
  async change(command:StatusCommand,signature:`0x${string}`):Promise<ChangeReply>{
    return confined(async()=>await records(this.env).change(command,signature) as ChangeReply);
  }
  override async fetch(){return unavailable();}
}

export class StatusSource extends WorkerEntrypoint<Environment> {
  async openPublication(){return confined(()=>records(this.env).openPublication());}
  async guardPublication(id:string,action:'current'|'restore'){
    return confined(async()=>({value:await records(this.env).guardPublication(id,action)}));
  }
  async finishPublication(id:string){
    try{return await records(this.env).finishPublication(id);}catch{return false;}
  }
  async closePublication(id:string){await records(this.env).closePublication(id);}
  async current(){try{return await records(this.env).candidate();}catch{return null;}}
  async restore(head:VerifiedStatusHead){return confined(()=>records(this.env).restore(head));}
  async authorizeRelease(head:VerifiedStatusHead){
    try{return await records(this.env).authorizeRelease(head);}catch{return false;}
  }
  override async fetch(){return unavailable();}
}
