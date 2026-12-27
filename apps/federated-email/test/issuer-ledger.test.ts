import {DatabaseSync} from 'node:sqlite';
import {expect,it} from 'vitest';
import {issuerLedger,opened,openedBatchMs,openedBatches,type StatusCore} from '../src/issuer-ledger.js';
import type {IssuerProfile,TemporarySql} from '@ap-federation/federated-email';
import {credentialDigestOf} from '@agenticprimitives/verifiable-credentials';
import {ledgerBinding,type VaultPins} from '../src/issuer-vault.js';

// The full encrypted integration runs with the built Core. Keep transaction
// rollback, concurrent updates and missing rows covered on every CI pin.
it('commits an allocation batch exactly once and fails closed on torn or competing rows',async()=>{
  const db=new DatabaseSync(':memory:');
  const storage:TemporarySql={
    sql:{exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}
      catch(e){db.exec('ROLLBACK');throw e;}},
  };
  const issuer='eip155:3431798:0x'+'a'.repeat(40);
  const codec={
    async seal(resource:string,object:object){return JSON.stringify({resource,object});},
    async open(resource:string,value:string){
      const doc=JSON.parse(value);
      expect(doc.resource).toBe(resource);
      return doc.object;
    },
  };
  const api:StatusCore={
    createCredentialStatusHistory(){throw Error('out of scope');},
    credentialStatusHead(){return {type:'CredentialStatusHeadV1',issuer,sequence:0,count:0,inventoryDigest:'0xaa'};},
    restoreCredentialStatusSlots(){return [];},
    planCredentialStatusChange(){throw Error('out of scope');},
  };
  const store=issuerLedger(storage,issuer,'0xbb',codec,api);
  try{
    db.exec("CREATE TRIGGER fail_commit BEFORE INSERT ON inventory BEGIN SELECT RAISE(ABORT,'offline');END;");
    const write=()=>store.transaction(tx=>tx.create('credential.handoff:allocated:jose:1',{sample:true}));
    await expect(write()).rejects.toThrow('offline');
    expect(db.prepare('SELECT COUNT(*) AS n FROM batches').get()?.n).toBe(0);
    expect(db.prepare('SELECT COUNT(*) AS n FROM lookup').get()?.n).toBe(0);
    db.exec('DROP TRIGGER fail_commit');
    const results=await Promise.allSettled([write(),write()]);
    expect(results.filter(r=>r.status==='fulfilled')).toHaveLength(1);
    expect(db.prepare('SELECT COUNT(*) AS n FROM batches').get()?.n).toBe(1);
    await expect(store.transaction(tx=>tx.create('another',{}),()=>{throw Error('expired');})).rejects.toThrow();
    expect((await store.open()).version).toBe(1);
    db.exec("UPDATE batches SET sealed='different'");
    expect((await store.open()).verifyBatches).toThrow();
    await expect(store.transaction(tx=>tx.read('credential.handoff:allocated:jose:1'))).rejects.toThrow();
    db.exec('DELETE FROM inventory');
    await expect(store.open()).rejects.toThrow();
  }finally{db.close();}
});

it('opens each ciphertext through custody once for its holder, and again when the row or the time changes',async()=>{
  const db=new DatabaseSync(':memory:');
  const storage:TemporarySql={
    sql:{exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}
      catch(e){db.exec('ROLLBACK');throw e;}},
  };
  const issuer='eip155:3431798:0x'+'a'.repeat(40);
  const unwrapped:string[]=[];
  let salt=0;
  const codec={
    async seal(resource:string,object:object){return JSON.stringify({resource,object,salt:salt++});},
    async open(resource:string,value:string){unwrapped.push(resource);return JSON.parse(value).object;},
  };
  const api:StatusCore={
    createCredentialStatusHistory(){throw Error('out of scope');},
    credentialStatusHead(){return {type:'CredentialStatusHeadV1',issuer,sequence:0,count:0,inventoryDigest:'0xaa'};},
    restoreCredentialStatusSlots(){return [];},
    planCredentialStatusChange(){throw Error('out of scope');},
  };
  let at=1_000_000;
  const kept=opened();
  const store=issuerLedger(storage,issuer,'0xbb',codec,api,kept,()=>at);
  const key=(n:number)=>'credential.handoff:allocated:jose:'+n;
  try{
    await store.transaction(tx=>tx.create(key(1),{sample:1}));
    // The holder sealed both texts itself. Reading them back asks custody for nothing.
    expect(await store.transaction(tx=>tx.read(key(1)))).toEqual({sample:1});
    const first=await store.open();
    expect(unwrapped).toEqual([]);
    // What a caller does to its copy never reaches the kept one.
    first.meta.batches.push('0xcc');
    (await store.transaction(async tx=>{const r=await tx.read(key(1)) as {sample:number};r.sample=9;return r;}));
    expect((await store.open()).meta.batches).toHaveLength(1);
    expect(await store.transaction(tx=>tx.read(key(1)))).toEqual({sample:1});
    expect(unwrapped).toEqual([]);
    // A second holder of the same rows has opened nothing yet.
    const other=issuerLedger(storage,issuer,'0xbb',codec,api,opened(),()=>at);
    expect(await other.transaction(tx=>tx.read(key(1)))).toEqual({sample:1});
    expect(unwrapped).toEqual(['credential.publication:inventory:1','credential.handoff:batch:1']);
    // Without a holder every read is unwrapped, as before.
    await issuerLedger(storage,issuer,'0xbb',codec,api).open();
    expect(unwrapped).toHaveLength(3);
    unwrapped.length=0;
    // A batch is kept for a short time only. The inventory is kept while its row is unchanged.
    at+=openedBatchMs;
    expect(await store.transaction(tx=>tx.read(key(1)))).toEqual({sample:1});
    expect(unwrapped).toEqual(['credential.handoff:batch:1']);
    unwrapped.length=0;
    // Only the few most recent batches are kept.
    for(let n=2;n<=openedBatches+1;n++)await store.transaction(tx=>tx.create(key(n),{sample:n}));
    expect(kept.batches.size).toBe(openedBatches);
    expect([...kept.batches.keys()]).toEqual([2,3,4,5]);
    expect(unwrapped).toEqual([]);
    // A row that changed under the holder is never answered from memory.
    const row=db.prepare('SELECT sealed FROM inventory').get() as {sealed:string};
    const changed=JSON.parse(row.sealed);changed.salt=-1;
    db.prepare('UPDATE inventory SET sealed=?').run(JSON.stringify(changed));
    await store.open();
    expect(unwrapped).toEqual(['credential.publication:inventory:5']);
    const batch=db.prepare('SELECT sealed FROM batches WHERE revision=5').get() as {sealed:string};
    db.exec("UPDATE batches SET sealed='different' WHERE revision=5");
    await expect(store.transaction(tx=>tx.read(key(5)))).rejects.toThrow();
    // A write that did not commit leaves nothing kept from it.
    db.prepare('UPDATE inventory SET sealed=?').run(row.sealed);
    db.prepare('UPDATE batches SET sealed=? WHERE revision=5').run(batch.sealed);
    await store.open();
    db.exec("CREATE TRIGGER fail_commit BEFORE INSERT ON inventory BEGIN SELECT RAISE(ABORT,'offline');END;");
    const before=kept.inventory?.sealed;
    expect(before).toBe(row.sealed);
    await expect(store.transaction(tx=>tx.create(key(99),{sample:99}))).rejects.toThrow('offline');
    expect(kept.inventory?.sealed).toBe(before);
    expect(kept.batches.has(6)).toBe(false);
  }finally{db.close();}
});

// Spec 465 §4. The deployed naming ledger was created under the digest of its
// pins. Adding the member type to those pins must open the same ledger.
it('opens a ledger created before the member type under pins that now carry it, and under no other pins',async()=>{
  const db=new DatabaseSync(':memory:');
  const storage:TemporarySql={
    sql:{exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}
      catch(e){db.exec('ROLLBACK');throw e;}},
  };
  const issuer='eip155:3431798:0x'+'a'.repeat(40);
  const codec={
    async seal(resource:string,object:object){return JSON.stringify({resource,object});},
    async open(_resource:string,value:string){return JSON.parse(value).object;},
  };
  const api:StatusCore={
    createCredentialStatusHistory(){throw Error('out of scope');},
    credentialStatusHead(){return {type:'CredentialStatusHeadV1',issuer,sequence:0,count:0,inventoryDigest:'0xaa'};},
    restoreCredentialStatusSlots(){return [];},
    planCredentialStatusChange(){throw Error('out of scope');},
  };
  const word=(c:string)=>('0x'+c.repeat(64)) as `0x${string}`;
  const profile={account:issuer,did:'did:web:names.example.invalid:a:0x'+'a'.repeat(40),typeId:'n'} as IssuerProfile;
  const pins:VaultPins={station:'names',profile,audience:'0x'+'8'.repeat(40),grantDigest:word('f'),keyId:crypto.randomUUID()};
  const withMember:VaultPins={...pins,member:{profile:{...profile,typeId:'m'},grantDigest:word('4')}};
  try{
    // The ledger as the deployed code created it: bound to the digest of the whole pins object.
    await issuerLedger(storage,issuer,credentialDigestOf(pins),codec,api).transaction(tx=>tx.create('credential.handoff:allocated:jose:1',{sample:true}));
    const open=(p:VaultPins)=>issuerLedger(storage,issuer,ledgerBinding(p),codec,api).open();
    expect((await open(pins)).version).toBe(1);
    expect((await open(withMember)).version).toBe(1);
    await expect(open({...withMember,grantDigest:word('e')})).rejects.toThrow();
    await expect(open({...pins,station:undefined})).rejects.toThrow();
    // The digest of the pins with the member type in it would have been refused.
    await expect(issuerLedger(storage,issuer,credentialDigestOf(withMember),codec,api).open()).rejects.toThrow();
  }finally{db.close();}
});

// Ring 0 spec 466 L51.
it('seals under the revision it writes, whatever keys were asked for ahead, and forgets the rest',async()=>{
  const db=new DatabaseSync(':memory:');
  const storage:TemporarySql={
    sql:{exec(q,...args){const rows=db.prepare(q).all(...args);return {toArray:()=>rows};}},
    transactionSync(fn){db.exec('BEGIN IMMEDIATE');try{const v=fn();db.exec('COMMIT');return v;}
      catch(e){db.exec('ROLLBACK');throw e;}},
  };
  const issuer='eip155:3431798:0x'+'a'.repeat(40);
  const api:StatusCore={
    createCredentialStatusHistory(){throw Error('out of scope');},
    credentialStatusHead(){return {type:'CredentialStatusHeadV1',issuer,sequence:0,count:0,inventoryDigest:'0xaa'};},
    restoreCredentialStatusSlots(){return [];},
    planCredentialStatusChange(){throw Error('out of scope');},
  };
  const custody=()=>{
    const ahead=new Set<string>(),sealed:string[]=[];
    return {ahead,sealed,codec:{
      prepare(r:string){ahead.add(r);},release(){ahead.clear();},
      async seal(resource:string,object:object){sealed.push(resource+(ahead.delete(resource)?' ahead':' now'));return JSON.stringify({resource,object});},
      async open(_:string,value:string){return JSON.parse(value).object;},
    }};
  };
  const names=(n:number)=>['credential.handoff:batch:'+n,'credential.publication:inventory:'+n];
  const one=custody(),two=custody();
  const first=issuerLedger(storage,issuer,'0xbb',one.codec,api),second=issuerLedger(storage,issuer,'0xbb',two.codec,api);
  const write=(l:typeof first,n:number)=>l.transaction(tx=>tx.create('credential.handoff:allocated:jose:'+n,{n}));
  try{
    first.prepare();second.prepare();
    expect([...one.ahead]).toEqual(names(1));
    await write(second,1);
    expect(two.sealed).toEqual(names(1).map(r=>r+' ahead'));
    // Another write landed first: nothing is sealed under the revision this one expected.
    await write(first,2);
    expect(one.sealed).toEqual(names(2).map(r=>r+' ahead'));
    expect(one.ahead.size).toBe(0);
    expect((await first.open()).version).toBe(2);
    first.prepare();first.forget();
    expect(one.ahead.size).toBe(0);
    expect((await first.open()).version).toBe(2);
  }finally{db.close();}
});
