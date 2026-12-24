import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {spawn} from 'node:child_process';
import {generateKeyPairSync,createHash} from 'node:crypto';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
const h=s=>createHash('sha256').update(s).digest('hex');
const pairs=Array.from({length:2},()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')}));
function authorization(epoch,nonce,now=200){const k=pairs[epoch];const i={domain:DOMAIN_V2,deployment:h('deployment'),audience:h('audience'),principal:h('principal'),keyID:issuerID(k.ed.publicKey,k.pq.publicKey),keyEpoch:epoch,policyHash:h('policy'),actionHash:h('action'),nonce:h(nonce),issuedAt:100,expiresAt:500};return {receipt:issueEpoch(i,k.ed.privateKey,k.pq.privateKey),ctx:{current:{principal:i.principal,keyEpoch:epoch,ed:k.ed.publicKey,pq:k.pq.publicKey},expected:i,now}};}
function path(t,cap=8){const d=mkdtempSync(join(tmpdir(),'zv-outbox-'));t.after(()=>rmSync(d,{recursive:true,force:true}));const p=join(d,'outbox.db');initializeEpochOutbox(p,cap);return p;}
const accept=(g,o)=>g.accept(o.receipt,o.ctx);
test('atomic accepted intent appears pending after restart, duplicate denied',t=>{const p=path(t),a=authorization(0,'one');let g=openEpochOutbox(p);const id=accept(g,a);assert.ok(id);g.close();g=openEpochOutbox(p);assert.equal(g.pending().length,1);assert.equal(g.pending()[0].id,id);assert.equal(accept(g,a),null);g.close();});
test('same principal nonce remains consumed across key rotation, old epoch denied after observing new epoch',t=>{const g=openEpochOutbox(path(t));assert.ok(accept(g,authorization(0,'one')));assert.equal(accept(g,authorization(1,'one')),null);assert.ok(accept(g,authorization(1,'two')));assert.equal(accept(g,authorization(0,'three')),null);g.close();});
test('invalid exact context, cap and backwards clock deny additional pending effects',t=>{const p=path(t,1),g=openEpochOutbox(p),a=authorization(0,'one');assert.equal(g.accept(a.receipt,{...a.ctx,expected:{...a.ctx.expected,actionHash:h('changed')}}),null);assert.equal(g.pending().length,0);assert.ok(accept(g,a));assert.equal(accept(g,authorization(0,'two',199)),null);assert.equal(accept(g,authorization(0,'three',201)),null);g.close();});
test('SQLite failure rolls back both epoch and nonce/outbox write, clean retry possible',t=>{const p=path(t);let db=new DatabaseSync(p);db.exec("CREATE TRIGGER fail_insert BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;");db.close();let g=openEpochOutbox(p);const a=authorization(1,'one');assert.throws(()=>accept(g,a),/fixture failure/);assert.equal(g.pending().length,0);g.close();db=new DatabaseSync(p);assert.equal(db.prepare('SELECT COUNT(*) AS n FROM latest_keys').get().n,0);db.exec('DROP TRIGGER fail_insert');db.close();g=openEpochOutbox(p);assert.ok(accept(g,a));g.close();});
test('test acknowledgement is idempotent, stays consumed after restart, conflicting result denied',t=>{const p=path(t),g=openEpochOutbox(p),a=authorization(0,'one');const id=accept(g,a);assert.equal(g.acknowledgeTest(id,h('result')),true);assert.equal(g.acknowledgeTest(id,h('result')),true);assert.equal(g.acknowledgeTest(id,h('other')),false);assert.equal(g.pending().length,0);g.close();const reopened=openEpochOutbox(p);assert.equal(reopened.pending().length,0);assert.equal(accept(reopened,a),null);reopened.close();});

test('two independent processes racing for one authorization enqueue exactly once',async t=>{
 const p=path(t),a=authorization(0,'race'),worker=p+'.mjs';
 const meta={receipt:a.receipt,expected:a.ctx.expected,now:a.ctx.now,principal:a.ctx.current.principal,epoch:a.ctx.current.keyEpoch,ed:a.ctx.current.ed.export({type:'spki',format:'pem'}),pq:a.ctx.current.pq.export({type:'spki',format:'pem'})};
 writeFileSync(worker,`import {createPublicKey} from 'node:crypto';import {openEpochOutbox} from ${JSON.stringify(new URL('./epoch-outbox.mjs',import.meta.url).href)};const m=${JSON.stringify(meta)};const g=openEpochOutbox(process.argv[2]);console.log(g.accept(m.receipt,{expected:m.expected,now:m.now,current:{principal:m.principal,keyEpoch:m.epoch,ed:createPublicKey(m.ed),pq:createPublicKey(m.pq)}})===null?'denied':'accepted');g.close();`);
 const run=()=>new Promise((resolve,reject)=>{const x=spawn(process.execPath,[worker,p]);let stdout='',stderr='';x.stdout.on('data',d=>stdout+=d);x.stderr.on('data',d=>stderr+=d);x.on('error',reject);x.on('exit',c=>c===0?resolve(stdout.trim()):reject(Error(stderr)));});
 assert.deepEqual((await Promise.all([run(),run()])).sort(),['accepted','denied']);
 const g=openEpochOutbox(p);assert.equal(g.pending().length,1);g.close();
});
