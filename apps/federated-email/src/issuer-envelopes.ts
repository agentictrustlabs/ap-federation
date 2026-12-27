import {workloadLeases} from './workload-lease.js';
import {base64url} from 'jose';
// One per-issuer external KEK. Only transient record keys enter this vault.
// There is no signing method or authority on this binding.
import {akcsVaultKeyRef,selectVaultKeyProvider} from '@agenticprimitives/key-custody';

export type Wrapper=Pick<ReturnType<typeof selectVaultKeyProvider>,'generateSessionDataKey'|'decryptSessionDataKey'>&{
  /** Holds a current token for new data keys. A hint: a failure is met by the write itself. */
  ready?():Promise<void>;
};
export interface Envelope {
  envelope:{owner:string;resource:string;classification:string;crypto:{dekKid:string;keyVersion:string;aadFormat?:number}};
  ciphertext:Uint8Array;wrappedDek:Uint8Array;
}
export interface Envelopes {
  sealEnvelope(input:{owner:string;resource:string;classification:'pii.sensitive';data:object;wrapper:Wrapper}):Promise<Envelope>;
  openEnvelope(input:Envelope & {wrapper:Wrapper}):Promise<unknown>;
}
type Access={baseUrl:string;tenantId:string;keyId:string;purpose:string;operation:'data-key-generate'|'data-key-unwrap'};
type DataKey=Awaited<ReturnType<Wrapper['generateSessionDataKey']>>;
type KeyAsk=Parameters<Wrapper['generateSessionDataKey']>[0];
/** What the vault package binds a record's data key to. A context that differs from what it asks is not used. */
const wrapProfile='agentic-delegated-vault-v1';
export interface VaultKeys {workload(access:Access):Promise<Access & {token:string;expiresAt:number}>}
const baseUrl='https://email-kms.agenticprimitives.net';
// One data-key tenant per station. The operator's pins choose; a request never does.
const tenants={email:'commons-email-vault-v1',names:'commons-names-vault-v1'} as const;
// One per isolate: the vault object keeps it between requests.
const leases=new WeakMap<VaultKeys,ReturnType<typeof workloadLeases>>();
function ensure(ok:unknown):asserts ok {if(!ok)throw Error('vault_unavailable');}

export function issuerWrapper(account:string,keyId:string,keys:VaultKeys,transport:{fetch(request:Request):Promise<Response>},now=Date.now,
  station:keyof typeof tenants='email'):Wrapper {
  const owner=account.split(':')[2]!;
  ensure(Object.hasOwn(tenants,station));
  const tenantId=tenants[station];
  ensure(typeof transport?.fetch==='function'&&/^eip155:[1-9]\d*:0x(?!0{40}$)[a-f0-9]{40}$/.test(account)&&
    /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(keyId));
  const purpose='vault-kek:'+owner;
  let lease=leases.get(keys);
  if(!lease)leases.set(keys,lease=workloadLeases(now));
  const leased=lease;
  const token=(operation:Access['operation'])=>{
    const access={baseUrl,tenantId,keyId,purpose,operation};
    return leased(access,()=>keys.workload({...access}),(lease,at)=>
      ensure(Object.entries(access).every(([k,v])=>lease[k as keyof Access]===v)&&
        typeof lease.token==='string'&&/^[^\s]{1,16384}$/.test(lease.token)&&
        Number.isSafeInteger(lease.expiresAt)&&at<lease.expiresAt&&lease.expiresAt<=at+60000));
  };
  function provider(operation:Access['operation']){
    const path='/v1/data-keys/'+(operation==='data-key-generate'?'generate':'unwrap');
    return selectVaultKeyProvider({kmsKeyRef:akcsVaultKeyRef(owner),agenticKms:{
      baseUrl,tenantId,acceptedProtectionLevels:['CVM_WRAPPED'],maxRetries:0,timeoutMs:4000,
      tokenProvider:()=>token(operation),
      fetch:(url,opts)=>{
        ensure(url===baseUrl+path&&opts?.method==='POST'&&opts.redirect==='manual');
        return transport.fetch(new Request(url,opts));
      },
    }});
  }
  return {
    ready() {return token('data-key-generate').then(()=>undefined,()=>undefined);},
    async generateSessionDataKey(input) {
      const dk=await provider('data-key-generate').generateSessionDataKey(input);
      if(dk.keyId!==keyId||!dk.encryptedDataKey.length||!/^\d+$/.test(dk.keyVersion)||Number(dk.keyVersion)<1){
        dk.plaintextDataKey.fill(0);
        throw Error('vault_unavailable');
      }
      return dk;
    },
    async decryptSessionDataKey(input) {
      ensure(input.keyId===keyId);
      return provider('data-key-unwrap').decryptSessionDataKey(input);
    },
  };
}

// Keep ciphertext and wrapped bytes inside the encrypted repository adapter.
// Wipe transient plaintext bytes even if AP's envelope operation fails.
export function createCodec(account:string,core:Envelopes,provider:Wrapper) {
  const classification='pii.sensitive';
  async function use<T>(operation:(wrapper:Wrapper)=>Promise<T>) {
    let clear:Uint8Array|undefined;
    try {
      return await operation({
        async generateSessionDataKey(input) {
          const dk=await provider.generateSessionDataKey(input);
          clear=dk.plaintextDataKey;
          return dk;
        },
        async decryptSessionDataKey(input) {
          clear=await provider.decryptSessionDataKey(input);
          return clear;
        },
      });
    } finally {clear?.fill(0);}
  }
  // Ring 0 spec 466 L42. A write seals two records and each needs a fresh data
  // key from custody. The keys do not depend on the records, so both are asked
  // for as soon as there is something to write. One key seals one record, once.
  const said=(ask:KeyAsk|undefined)=>JSON.stringify(Object.entries((ask as {aadContext?:object}|undefined)?.aadContext??{}).sort(([a],[b])=>a<b?-1:1));
  const ahead=new Map<string,{ask:KeyAsk;made:Promise<DataKey>}>();
  const wiped=(made:Promise<DataKey>)=>{void made.then(dk=>dk.plaintextDataKey.fill(0),()=>undefined);};
  return {
    prepare(resource:string) {
      if(ahead.has(resource))return;
      const ask={aadContext:{owner:account.toLowerCase(),resource,classification,profile:wrapProfile}} as KeyAsk;
      const made=provider.generateSessionDataKey(ask);
      made.catch(()=>undefined); // met by the seal that uses it
      ahead.set(resource,{ask,made});
    },
    /** Forget the keys nothing was sealed with. */
    release() {for(const {made} of ahead.values())wiped(made);ahead.clear();},
    async seal(resource:string,data:object) {
      const ready=ahead.get(resource);ahead.delete(resource);
      const sealed=await use(wrapper=>core.sealEnvelope({owner:account,resource,classification,data,wrapper:{
        ...wrapper,
        async generateSessionDataKey(input) {
          if(!ready||said(ready.ask)!==said(input)){if(ready)wiped(ready.made);return wrapper.generateSessionDataKey(input);}
          return ready.made;
        },
      }})).finally(()=>{if(ready)wiped(ready.made);});
      return JSON.stringify({envelope:sealed.envelope,ciphertext:base64url.encode(sealed.ciphertext),wrappedDek:base64url.encode(sealed.wrappedDek)});
    },
    async open(resource:string,text:string) {
      const {envelope,ciphertext,wrappedDek}=JSON.parse(text);
      ensure(envelope.owner===account&&envelope.resource===resource&&envelope.classification===classification&&
        envelope.deletedAt===null&&envelope.crypto.aadFormat===2&&typeof ciphertext==='string'&&typeof wrappedDek==='string');
      return use(wrapper=>core.openEnvelope({envelope,ciphertext:base64url.decode(ciphertext),wrappedDek:base64url.decode(wrappedDek),wrapper}));
    },
  };
}
