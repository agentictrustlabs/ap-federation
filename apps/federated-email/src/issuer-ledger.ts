// Private SQLite-backed issuer transaction adapter. Await external envelope
// custody outside the write transaction, then commit the immutable batch,
// its lookup index and the encrypted status inventory in one guarded write.
import {credentialDigestOf as digest} from '@agenticprimitives/verifiable-credentials';
import type {Hex,IssuerTransaction,IssuerCore,Reservation,TemporarySql} from '@ap-federation/federated-email';
import type {createCodec} from './issuer-envelopes.js';
import type {StatusCommand} from './status-change.js';

type Origin=Parameters<IssuerCore['createCredentialStatusHistory']>[0];
type History=Origin & {type:'CredentialStatusHistoryV1';events:unknown[]};
export interface Head {issuer:string;sequence:number;count:number;inventoryDigest:Hex}
type Inventory=Head & {type:'CredentialStatusHeadV1'};
export type Slot={list:string;index:number;status:'valid'|'revoked'|'suspended'};
export interface StatusCore {
  createCredentialStatusHistory(origin:Origin):History;
  credentialStatusHead(issuer:string,sequence:number,histories:History[]):Inventory;
  restoreCredentialStatusSlots(head:Inventory,histories:History[]):readonly Slot[];
  /** Throws an error with a fixed `reason` when the change is not the next one this history allows. */
  planCredentialStatusChange(history:History,command:StatusCommand):{history:History;duplicate:boolean};
}
type Index={tag:Hex;revision:number};
type Meta={binding:Hex;index:Hex;batches:Hex[];head:Inventory;histories:History[];
  /** The sequence each changed credential last changed at. Absent in a ledger with no change. */
  changes?:Record<string,number>};
/** What a change keeps beside the new history: the command and the signature that allowed it. */
export interface KeptChange {command:StatusCommand;signature:Hex}
const replay='credential.status:';
const pending='credential.handoff:reserved:';
const change='credential.change:';
const resource=(revision:number)=>'credential.handoff:batch:'+revision;
const metaResource=(revision:number)=>'credential.publication:inventory:'+revision;
const tag=(resource:string)=>digest({resource});
const sorted=(rows:Index[])=>rows.sort((a,b)=>a.tag<b.tag?-1:a.tag>b.tag?1:0);
const alias=(digest:string)=>'credential.handoff:release:'+digest;
export function ensure(ok:unknown):asserts ok {if(!ok)throw Error('issuer_vault_unavailable');}

// Every step of one issuance reads the same inventory and the same new batch,
// and each read asked custody to unwrap the same data key again. The holder
// of this object (one Durable Object) keeps what it has already opened or has
// just sealed itself, in memory only. An entry answers only for the exact
// ciphertext it came from, so a changed row is opened through custody as
// before. The inventory holds digests, slots and statuses. A batch holds a
// reservation and its sealed credential, so batches are few and short lived.
export interface Opened {
  inventory?:{sealed:string;meta:unknown};
  batches:Map<number,{sealed:string;records:Record<string,object>;until:number}>;
}
/** How often a change reads the ledger again when other writes land first. */
export const changeTries=5;
export const openedBatches=4;
export const openedBatchMs=120_000;
export const opened=():Opened=>({batches:new Map()});

type Codec=Pick<ReturnType<typeof createCodec>,'seal'|'open'>&Partial<ReturnType<typeof createCodec>>;
export function issuerLedger(db:TemporarySql,issuer:string,binding:Hex,codec:Codec,core:StatusCore,
                             kept?:Opened,now:()=>number=Date.now) {
  const {sql}=db;
  const keepBatch=(n:number,sealed:string,records:Record<string,object>)=>{
    if(!kept)return;
    kept.batches.delete(n);
    kept.batches.set(n,{sealed,records:structuredClone(records),until:now()+openedBatchMs});
    for(const [k,v] of kept.batches)if(kept.batches.size>openedBatches||now()>=v.until)kept.batches.delete(k);else break;
  };
  const openInventory=async(version:number,sealed:string)=>{
    if(kept?.inventory?.sealed===sealed)return structuredClone(kept.inventory.meta) as Meta;
    const meta=await codec.open(metaResource(version),sealed) as Meta;
    if(kept)kept.inventory={sealed,meta:structuredClone(meta)};
    return meta;
  };
  sql.exec('CREATE TABLE IF NOT EXISTS batches (revision INTEGER PRIMARY KEY, sealed TEXT NOT NULL)');
  sql.exec('CREATE TABLE IF NOT EXISTS lookup (tag TEXT PRIMARY KEY, revision INTEGER NOT NULL REFERENCES batches(revision))');
  sql.exec('CREATE TABLE IF NOT EXISTS inventory (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, sealed TEXT NOT NULL)');
  const current=()=>sql.exec('SELECT revision, sealed FROM inventory WHERE singleton=1').toArray()[0];
  const revision=()=>Number(sql.exec('SELECT revision FROM inventory WHERE singleton=1').toArray()[0]?.revision??0);
  async function open(){
    const row=current();
    const version=Number(row?.revision??0);
    const keys=sql.exec('SELECT tag,revision FROM lookup ORDER BY tag').toArray() as Index[];
    const size=Number(sql.exec('SELECT COUNT(*) AS n FROM batches').toArray()[0]?.n);
    ensure(size===version && (version>0 || (!row&&!keys.length)));
    const meta:Meta=row?await openInventory(version,String(row.sealed)):
      {binding,index:digest({keys}),batches:[],head:core.credentialStatusHead(issuer,0,[]),histories:[]};
    ensure(meta.binding===binding && meta.index===digest({keys}) && meta.head.issuer===issuer &&
      meta.batches.length===version);
    const verifyBatches=()=>{
      // The inventory authenticates each ciphertext committed with a history.
      // Check the full journal before releasing derived status slots, without
      // reopening any sealed credential or asking custody for its data key.
      for(let n=1;n<=version;n++){
        const batch=sql.exec('SELECT sealed FROM batches WHERE revision=?',n).toArray()[0];
        ensure(batch&&meta.batches[n-1]===digest({sealed:batch.sealed}));
      }
    };
    const slots=core.restoreCredentialStatusSlots(meta.head,meta.histories);
    const check=()=>ensure(revision()===version);
    check();
    // Bind a short publication to the exact inventory, index and ciphertexts.
    // Recheck even same-revision storage damage without asking the custodian
    // to unwrap the same inventory at each step of a single publication.
    const intact=()=>{
      check();
      ensure(current()?.sealed===row?.sealed&&
        Number(sql.exec('SELECT COUNT(*) AS n FROM batches').toArray()[0]?.n)===version&&
        digest({keys:sql.exec('SELECT tag,revision FROM lookup ORDER BY tag').toArray()})===meta.index);
      verifyBatches();
    };
    return {version,keys,meta,slots,check,verifyBatches,intact};
  }

  async function transaction<T>(work:(tx:IssuerTransaction)=>Promise<T>,guard?:()=>void) {
    try{return await attempt(work,guard);}finally{codec.release?.();}
  }
  async function attempt<T>(work:(tx:IssuerTransaction)=>Promise<T>,guard?:()=>void) {
    const {version,meta,keys,slots,check}=await open();
    const byId=new Map(keys.map(x=>[x.tag,x.revision]));
    const histories=new Map(meta.histories.map(h=>[replay+h.credentialDigest,h]));
    const staged=new Map<string,object>();
    const opened=new Map<number,Record<string,object>>();
    const tx:IssuerTransaction={
      async read(key) {
        if(staged.has(key))return staged.get(key)!;
        if(key.startsWith(replay))return histories.get(key)??null;
        const n=byId.get(tag(key));
        if(n===undefined)return null;
        if(!opened.has(n)){
          const row=sql.exec('SELECT sealed FROM batches WHERE revision=?',n).toArray()[0];
          ensure(row&&meta.batches[n-1]===digest({sealed:row.sealed}));
          const text=String(row.sealed),held=kept?.batches.get(n);
          let records:Record<string,object>;
          if(held&&held.sealed===text&&now()<held.until)records=structuredClone(held.records);
          else {
            records=await codec.open(resource(n),text) as Record<string,object>;
            keepBatch(n,text,records);
          }
          opened.set(n,records);
        }
        const records=opened.get(n)!;
        ensure(Object.hasOwn(records,key)&&!!records[key]);
        return records[key];
      },
      async create(key,value) {
        ensure(!staged.has(key)&&!byId.has(tag(key))&&!histories.has(key));
        // There is something to write: ask custody for both data keys now.
        codec.prepare?.(resource(version+1));codec.prepare?.(metaResource(version+1));
        staged.set(key,value);
        if(key.startsWith(pending)){
          const reservation=value as Reservation;
          await tx.create(alias(digest(reservation)),{key:key.slice(pending.length)});
        }
      },
      async allocated(list,index){return slots.some(s=>s.list===list&&s.index===index);},
    };
    const result=await work(tx);
    check();
    if(!staged.size)return result;
    const next=version+1;
    const added:Index[]=[];
    for(const [key,value] of staged) {
      if(key.startsWith(replay)){
        const h=value as History;
        const record=staged.get('credential.issued:'+h.credentialDigest);
        ensure(key===replay+h.credentialDigest && record && digest(record)===h.issuanceDigest &&
          h.issuer===issuer && h.events.length===0);
        meta.histories.push(h);
        meta.head=core.credentialStatusHead(issuer,meta.head.sequence+1,meta.histories);
        // The only authoritative copy of each history is in the encrypted
        // inventory. A status change cannot silently edit a sealed handoff.
        staged.delete(key);
      }else if(key.startsWith(change)){
        // One change of one credential. The issued record, its reservation and
        // its slots stay as they are. Core replays the whole history first.
        const {command}=value as KeptChange;
        const n=meta.histories.findIndex(h=>h.credentialDigest===command.credentialDigest);
        if(n<0)throw Error('unknown_credential');
        ensure(staged.size===1&&key===change+command.operationId);
        const plan=core.planCredentialStatusChange(meta.histories[n]!,command);
        ensure(!plan.duplicate);
        meta.histories[n]=plan.history;
        meta.head=core.credentialStatusHead(issuer,meta.head.sequence+1,meta.histories);
        meta.changes={...meta.changes,[command.credentialDigest]:meta.head.sequence};
        added.push({tag:tag(key),revision:next});
      }else added.push({tag:tag(key),revision:next});
    }
    meta.index=digest({keys:sorted([...keys,...added])});
    const batch=await codec.seal(resource(next),Object.fromEntries(staged));
    meta.batches.push(digest({sealed:batch}));
    const inventory=await codec.seal(metaResource(next),meta);
    db.transactionSync(()=>{
      check();
      guard?.();
      sql.exec('INSERT INTO batches VALUES (?,?)',next,batch);
      for(const item of added)sql.exec('INSERT INTO lookup VALUES (?,?)',item.tag,next);
      sql.exec('INSERT OR REPLACE INTO inventory VALUES (1,?,?)',next,inventory);
    });
    // Only after the commit: this object sealed both texts from these values.
    if(kept)kept.inventory={sealed:inventory,meta:structuredClone(meta)};
    keepBatch(next,batch,Object.fromEntries(staged) as Record<string,object>);
    return result;
  }
  return {
    transaction,open,
    /**
     * Ask custody for the next write's two data keys before the write is allowed (Ring 0 spec 466 L51). A key opens
     * nothing and records nothing. The caller calls `forget` when there is no write after all. When another write
     * lands first, these keys belong to its revision: they are wiped unused and this write asks for its own.
     */
    prepare() {
      const next=revision()+1;
      codec.prepare?.(resource(next));codec.prepare?.(metaResource(next));
    },
    forget() {codec.release?.();},
    /** Whether this ledger holds a reservation under this key. A hint for `prepare`: the write reads it again. */
    reserved(key:Hex) {return sql.exec('SELECT 1 FROM lookup WHERE tag=?',tag(pending+key)).toArray().length>0;},
    async recorded(operationId:Hex) {
      return transaction(tx=>tx.read(change+operationId)) as Promise<KeptChange|null>;
    },
    /**
     * Record one status change, once. A repeat of the same command finds it. The same id with another command is
     * refused. The new history and head are one guarded write: when another write lands first, this one reads again,
     * because another person's issuance does not change what this command means.
     */
    async change(kept:KeptChange,guard:()=>void):Promise<'recorded'|'duplicate'> {
      const key=change+kept.command.operationId;
      for(let tries=1;;tries++) {
        const at=revision();
        try {
          return await transaction(async tx=>{
            const prior=await tx.read(key) as KeptChange|null;
            if(prior) {
              if(digest({command:prior.command})!==digest({command:kept.command}))throw Error('operation_conflict');
              return 'duplicate' as const;
            }
            await tx.create(key,kept);
            return 'recorded' as const;
          },guard);
        }catch(e) {if(tries>=changeTries||revision()===at)throw e;}
      }
    },
    async lookup(reservationDigest:Hex){
      const before=revision();
      return transaction(async tx=>{
        const row=await tx.read(alias(reservationDigest)) as {key:Hex}|null;
        if(!row||await tx.read('credential.handoff:sealed:'+row.key))return null;
        const reservation=await tx.read(pending+row.key) as Reservation|null;
        ensure(reservation && digest(reservation)===reservationDigest);
        return {key:row.key,reservation,unchanged:()=>ensure(before===revision())};
      });
    },
  };
}
