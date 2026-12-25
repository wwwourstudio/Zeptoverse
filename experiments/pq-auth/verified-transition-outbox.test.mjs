import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,copyFileSync,linkSync,writeFileSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash,generateKeyPairSync} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {issuerID} from './receipt.mjs';
import {DOMAIN_V2,issueEpoch,encodeEpochWire} from './epoch-receipt.mjs';
import {initializeEpochOutbox,openEpochOutbox} from './epoch-outbox.mjs';
import {captureTransitionSnapshot,snapshotDigest} from './epoch-transition.mjs';
import {transitionApprovalIntents,verifyTransitionApprovals} from './transition-approval.mjs';
import {initializeVerifiedTransitionHead,openVerifiedTransitionHead} from './verified-transition-head.mjs';
import {readVerifiedTransitionPending} from './verified-transition-outbox.mjs';

const h=x=>createHash('sha256').update(x).digest('hex'),keys=()=>({ed:generateKeyPairSync('ed25519'),pq:generateKeyPairSync('ml-dsa-65')});
const P=keys(),W=keys(),A=keys();
const scope=(name,k)=>({deployment:h('deploy'),audience:h(name+' audience'),policyHash:h(name+' policy'),current:{principal:h(name),keyEpoch:0,ed:k.ed.publicKey,pq:k.pq.publicKey}});
const ps=scope('payer',P),ws=scope('witness',W),as=scope('anchor',A);
const wire=(i,k)=>encodeEpochWire(issueEpoch(i,k.ed.privateKey,k.pq.privateKey));
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'zv-verified-pending-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const outbox=join(dir,'outbox.db'),witness=join(dir,'w.db'),anchor=join(dir,'a.db');initializeEpochOutbox(outbox,12);
 const genesis=snapshotDigest(captureTransitionSnapshot(outbox)),head={sequence:0,actionHash:'0'.repeat(64),snapshotDigest:genesis};
 initializeVerifiedTransitionHead(witness,'witness',ws,as,genesis);initializeVerifiedTransitionHead(anchor,'anchor',ws,as,genesis);
 const open=role=>openVerifiedTransitionHead(role==='witness'?witness:anchor,role,ws,as,genesis);
 const advance=(role,f)=>{const x=open(role);try{return x.advance(f.step,f.payerContext);}finally{x.close();}};
 const read=(pin,now=202,changes={})=>readVerifiedTransitionPending({outboxPath:outbox,witnessPath:witness,anchorPath:anchor,witnessScope:ws,anchorScope:as,genesisDigest:genesis,pin,now,...changes});
 return {dir,outbox,witness,anchor,genesis,head,advance,read};
}
function append(f,head,nonce,now){
 const prior=captureTransitionSnapshot(f.outbox),intent={domain:DOMAIN_V2,deployment:ps.deployment,audience:ps.audience,principal:ps.current.principal,keyEpoch:0,keyID:issuerID(ps.current.ed,ps.current.pq),policyHash:ps.policyHash,actionHash:h('inert '+nonce),nonce:h(nonce),issuedAt:100,expiresAt:900};
 const receipt=issueEpoch(intent,P.ed.privateKey,P.pq.privateKey),payerContext={current:ps.current,expected:intent,now};
 const db=openEpochOutbox(f.outbox);let id;try{id=db.accept(receipt,payerContext);assert.ok(id);}finally{db.close();}
 const step={prior,receiptWire:encodeEpochWire(receipt),nextDigest:snapshotDigest(captureTransitionSnapshot(f.outbox)),issuedAt:now+1,expiresAt:now+150,now:now+2};
 const args={...step,head,payerContext,witnessScope:ws,anchorScope:as},i=transitionApprovalIntents(args);step.witnessWire=wire(i.witness,W);step.anchorWire=wire(i.anchor,A);
 const pin=verifyTransitionApprovals({...args,witnessWire:step.witnessWire,anchorWire:step.anchorWire});
 return {step,payerContext,pin:{sequence:pin.sequence,actionHash:pin.actionHash,snapshotDigest:pin.snapshotDigest},id};
}
const denied=x=>assert.deepEqual(x,{status:'blocked'});
function acceptBoth(f,a){for(const role of ['witness','anchor'])assert.equal(f.advance(role,a),true);}
test('staged raw rows and partial advancement remain invisible until both exact heads and retained pin agree',t=>{
 const f=fixture(t);denied(f.read(f.head));const a=append(f,f.head,'first',200);denied(f.read(a.pin));
 assert.equal(f.advance('witness',a),true);denied(f.read(a.pin));
 assert.equal(f.advance('anchor',a),true);denied(f.read(f.head));denied(f.read({...a.pin,actionHash:h('wrong')}));denied(f.read(a.pin,201));denied(f.read(a.pin,350));
 const db=openEpochOutbox(f.outbox);let expected;try{expected=db.pending().map(row=>({...row}));}finally{db.close();}
 assert.deepEqual(f.read(a.pin),{status:'ready',pending:expected});assert.equal(expected[0].id,a.id);
 const b=append(f,a.pin,'second',250);denied(f.read(a.pin,252));denied(f.read(b.pin,252));
 assert.equal(f.advance('anchor',b),true);denied(f.read(b.pin,252));assert.equal(f.advance('witness',b),true);
 denied(f.read(a.pin,252));const rows=f.read(b.pin,252).pending;assert.deepEqual(rows.map(r=>r.id),[a.id,b.id]);
 assert.deepEqual(f.read(b.pin,252,{limit:1}).pending.map(r=>r.id),[a.id]);
});
test('different jointly approved forks with equal sequences cannot satisfy the exact agreement gate',t=>{
 const f=fixture(t),other=fixture(t);const a=append(f,f.head,'fork-a',200),b=append(other,other.head,'fork-b',200);
 assert.equal(a.pin.sequence,b.pin.sequence);assert.notEqual(a.pin.actionHash,b.pin.actionHash);
 assert.equal(f.advance('witness',a),true);assert.equal(f.advance('anchor',b),true);
 denied(f.read(a.pin));denied(f.read(b.pin));
});
test('tampered outbox, role head or raw acknowledgement cannot be exposed merely because stored heads match',t=>{
 const f=fixture(t),a=append(f,f.head,'first',200);acceptBoth(f,a);assert.equal(f.read(a.pin).status,'ready');
 const backup=join(f.dir,'backup.db');copyFileSync(f.outbox,backup);
 const db=openEpochOutbox(f.outbox);try{assert.equal(db.acknowledgeTest(a.id,h('inert ack')),true);}finally{db.close();}
 denied(f.read(a.pin));copyFileSync(backup,f.outbox);assert.equal(f.read(a.pin).status,'ready');
 const w=new DatabaseSync(f.witness);try{w.prepare('UPDATE head SET snapshot_digest=?').run(h('tamper'));}finally{w.close();}denied(f.read(a.pin));
});
test('aliases, stale locks, missing files, malformed pins and invalid limits fail closed with no pending metadata',t=>{
 const f=fixture(t),a=append(f,f.head,'first',200);acceptBoth(f,a);const alias=join(f.dir,'alias.db');linkSync(f.witness,alias);
 denied(f.read(a.pin,202,{anchorPath:alias}));denied(f.read(a.pin,202,{anchorPath:f.witness}));denied(f.read(a.pin,202,{witnessPath:join(f.dir,'missing')}));
 denied(readVerifiedTransitionPending(null));denied(readVerifiedTransitionPending([]));denied(f.read(null));denied(f.read({...a.pin,unexpected:true}));denied(f.read(a.pin,202,{limit:1001}));denied(f.read(a.pin,202,{limit:0}));
 const lock=f.outbox+'.stage.lock';writeFileSync(lock,'not ours',{flag:'wx'});denied(f.read(a.pin));assert.equal(readFileSync(lock,'utf8'),'not ours');
 rmSync(lock);assert.equal(f.read(a.pin).status,'ready');
});
test('newer independently retained pin detects partial and coordinated rollback; stale pin limitation reproduced',t=>{
 const f=fixture(t),a=append(f,f.head,'first',200);acceptBoth(f,a);
 const paths=[f.outbox,f.witness,f.anchor],backups=paths.map(p=>{const b=p+'.older';copyFileSync(p,b);return b;});
 const b=append(f,a.pin,'second',250);acceptBoth(f,b);assert.equal(f.read(b.pin,252).status,'ready');
 copyFileSync(backups[1],paths[1]);denied(f.read(b.pin,252));
 for(let i=0;i<paths.length;i++)copyFileSync(backups[i],paths[i]);denied(f.read(b.pin,252));
 // No independent fresh pin service exists. Deliberately reproduce why
 // accepting an old independently selected pin plus all three restored files
 // cannot claim production rollback protection.
 const stale=f.read(a.pin,252);assert.equal(stale.status,'ready');assert.equal(stale.pending.length,1);assert.equal(stale.pending[0].id,a.id);
});
