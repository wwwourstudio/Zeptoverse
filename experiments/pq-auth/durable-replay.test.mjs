import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawn} from 'node:child_process';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {DOMAIN,issuerID,issue} from './receipt.mjs';
import {initializeReplay,openReplay} from './durable-replay.mjs';
const ed=generateKeyPairSync('ed25519'),pq=generateKeyPairSync('ml-dsa-65'),h=s=>createHash('sha256').update(s).digest('hex');
const intent={domain:DOMAIN,deployment:h('deployment'),audience:h('audience'),issuer:issuerID(ed.publicKey,pq.publicKey),policyHash:h('policy'),actionHash:h('action'),nonce:h('nonce'),issuedAt:1000,expiresAt:5000};
const context={ed:ed.publicKey,pq:pq.publicKey,expected:intent,now:2000};
const receipt=issue(intent,ed.privateKey,pq.privateKey);
function dbTest(t,cap=8){const dir=mkdtempSync(join(tmpdir(),'zv-replay-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));const p=join(dir,'test.db');initializeReplay(p,cap);return p}
test('accept once, reject duplicate after close/reopen',t=>{const p=dbTest(t);let g=openReplay(p);assert(g.consume(receipt,context));g.close();g=openReplay(p);assert(!g.consume(receipt,context));g.close()});
test('misbound receipt consumes nothing, shared database sees committed nonce',t=>{let p=dbTest(t),a=openReplay(p),b=openReplay(p);assert(!a.consume(receipt,{...context,expected:{...intent,actionHash:h('other')}}));assert(b.consume(receipt,context));assert(!a.consume(receipt,context));a.close();b.close()});
test('fresh valid signature cannot reuse nonce, even after the original expires',t=>{let p=dbTest(t),g=openReplay(p);assert(g.consume(receipt,context));const i={...intent,issuedAt:6000,expiresAt:10000};assert(!g.consume(issue(i,ed.privateKey,pq.privateKey),{...context,expected:i,now:7000}));g.close()});
test('cap and backwards clock fail closed, persists across restart',t=>{let p=dbTest(t,1),g=openReplay(p);assert(g.consume(receipt,context));g.close();g=openReplay(p);const i={...intent,nonce:h('second')};const r=issue(i,ed.privateKey,pq.privateKey);assert(!g.consume(r,{...context,expected:i,now:1800}));assert(!g.consume(r,{...context,expected:i,now:2200}));g.close()});
test('explicit initialization cannot overwrite or accidentally open missing/invalid DB',t=>{let p=dbTest(t);assert.throws(()=>initializeReplay(p));assert.throws(()=>openReplay(p+'.missing'));writeFileSync(p+'.bad','not a database');assert.throws(()=>openReplay(p+'.bad'))});
test('two independent processes race for one receipt: exactly one consumes',async t=>{
 const p=dbTest(t);const worker=join(p+'.mjs');const meta={receipt,expected:intent,now:2000,ed:ed.publicKey.export({type:'spki',format:'pem'}),pq:pq.publicKey.export({type:'spki',format:'pem'})};
 writeFileSync(worker,`import {createPublicKey} from 'node:crypto'; import {openReplay} from ${JSON.stringify(new URL('./durable-replay.mjs',import.meta.url).href)};const m=${JSON.stringify(meta)};const db=openReplay(process.argv[2]);console.log(db.consume(m.receipt,{ed:createPublicKey(m.ed),pq:createPublicKey(m.pq),expected:m.expected,now:m.now}));db.close();`);
 const run=()=>new Promise((resolve,reject)=>{const x=spawn(process.execPath,[worker,p]);let s='',e='';x.stdout.on('data',d=>s+=d);x.stderr.on('data',d=>e+=d);x.on('exit',c=>c?reject(Error(e)):resolve(s.trim()));x.on('error',reject)});
 assert.deepEqual((await Promise.all([run(),run()])).sort(),['false','true']);
});
