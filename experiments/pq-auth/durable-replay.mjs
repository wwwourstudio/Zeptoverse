// Test-only persistent replay gate. Never call payment or blockchain APIs.
import { DatabaseSync } from 'node:sqlite';
import { openSync, closeSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import {canonical,verifyReceipt} from './receipt.mjs';
const SCHEMA=1;
function connect(path){
 const db=new DatabaseSync(path);
 db.exec('PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL;');
 return db;
}
// Explicit provisioning, refuses overwrite. A missing database must never be
// silently recreated by service startup. Trusted local file path only.
export function initializeReplay(path,cap=4096){
 if(!Number.isSafeInteger(cap)||cap<1||cap>1_000_000)throw Error('Invalid cap');
 closeSync(openSync(path,'wx',0o600));
 const db=connect(path);
 try{
  db.exec('BEGIN IMMEDIATE; CREATE TABLE settings (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, cap INTEGER NOT NULL, clock INTEGER NOT NULL); CREATE TABLE used (deployment TEXT NOT NULL, issuer TEXT NOT NULL, audience TEXT NOT NULL, nonce TEXT NOT NULL, intentHash TEXT NOT NULL, usedAt INTEGER NOT NULL, PRIMARY KEY(deployment,issuer,audience,nonce)) WITHOUT ROWID;');
  db.prepare('INSERT INTO settings VALUES (1,?,?,?)').run(SCHEMA,cap,-1);
  db.exec('COMMIT');
 }catch(e){try{db.exec('ROLLBACK')}catch{}throw e}finally{db.close()}
}
export function openReplay(path){
 if(!statSync(path).isFile())throw Error('Existing replay database required');
 const db=connect(path);
 try{
  const settings=db.prepare('SELECT version,cap,clock FROM settings WHERE id=1').get();
  if(settings?.version!==SCHEMA||!Number.isSafeInteger(settings.cap)||settings.cap<1||settings.cap>1_000_000||!Number.isSafeInteger(settings.clock)||settings.clock< -1)throw Error('Invalid replay state');
  db.prepare('SELECT deployment,issuer,audience,nonce,intentHash,usedAt FROM used LIMIT 1').get();
 }catch(e){db.close();throw e}
 const consume=(receipt,ctx)=>{
  // An invalid signature or mismatched exact intent never consumes a nonce.
  if(!verifyReceipt(receipt,ctx))return false;
  const i=receipt.intent;
  const hash=createHash('sha256').update(canonical(i)).digest('hex');
  db.exec('BEGIN IMMEDIATE');
  try{
   const s=db.prepare('SELECT cap,clock FROM settings WHERE id=1').get();
   if(!s||ctx.now<s.clock) {db.exec('ROLLBACK');return false;}
   // Keep clock monotonic for successfully accepted, persisted intents.
   if(db.prepare('SELECT 1 FROM used WHERE deployment=? AND issuer=? AND audience=? AND nonce=?').get(i.deployment,i.issuer,i.audience,i.nonce)||
      db.prepare('SELECT COUNT(*) AS n FROM used').get().n>=s.cap){db.exec('ROLLBACK');return false;}
   db.prepare('INSERT INTO used VALUES(?,?,?,?,?,?)').run(i.deployment,i.issuer,i.audience,i.nonce,hash,ctx.now);
   db.prepare('UPDATE settings SET clock=? WHERE id=1').run(ctx.now);
   db.exec('COMMIT');return true;
  }catch(e){try{db.exec('ROLLBACK')}catch{}throw e}
 };
 return {consume,close:()=>db.close()};
}
