import {DatabaseSync} from 'node:sqlite';
import {expect,it} from 'vitest';
import {issuerLedger,type StatusCore} from '../src/issuer-ledger.js';
import type {TemporarySql} from '@ap-federation/federated-email';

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
