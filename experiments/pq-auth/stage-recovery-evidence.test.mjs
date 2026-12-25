import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,symlinkSync,linkSync,renameSync,existsSync,mkdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {inspectStageRecoveryEvidence as inspect} from './stage-recovery-evidence.mjs';
function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'zv-recovery-review-'));t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const outboxPath=join(dir,'outbox.db'),archivePin={sequence:1,actionHash:'a'.repeat(64)},journal=outboxPath+'.transition-journal';
 const args={outboxPath,archivePin};
 return {dir,args,journal,lock:outboxPath+'.stage.lock',archive:journal+'.archive-1-'+archivePin.actionHash};
}
const h=b=>createHash('sha256').update(b).digest('hex');
test('bounded partial and empty evidence is fingerprinted and retained with no recovery authorization',t=>{
 const f=fixture(t);
 assert.deepEqual(inspect(f.args),{status:'review-required',evidence:{lock:{status:'absent'},journal:{status:'absent'},archive:{status:'absent'}}});
 writeFileSync(f.lock,'');writeFileSync(f.journal,'{"broken":');writeFileSync(f.archive,'{"example":1}');
 const r=inspect(f.args);
 assert.equal(r.status,'review-required');assert.equal(r.evidence.lock.format,'empty');
 assert.equal(r.evidence.lock.sha256,h(''));assert.equal(r.evidence.journal.format,'noncanonical-or-partial');assert.equal(r.evidence.journal.sha256,h('{"broken":'));assert.equal(r.evidence.archive.format,'canonical-object-unverified');
 assert.equal(r.evidence.archive.sha256,h('{"example":1}'));
 assert.equal(readFileSync(f.journal,'utf8'),'{"broken":');assert.ok(existsSync(f.lock));
 assert.equal(Object.hasOwn(r,'authorized'),false);assert.deepEqual(inspect(f.args),r);
});
test('symlink, hardlink, directory and oversized evidence block without reading target bytes',t=>{
 assert.deepEqual(inspect(null),{status:'blocked'});
 const f=fixture(t),target=join(f.dir,'target');writeFileSync(target,'keep');
 symlinkSync(target,f.lock);linkSync(target,f.journal);writeFileSync(f.archive,Buffer.alloc(4*1024*1024+1));
 assert.deepEqual(inspect(f.args).evidence,{lock:{status:'blocked'},journal:{status:'blocked'},archive:{status:'blocked'}});
 assert.equal(readFileSync(target,'utf8'),'keep');
 rmSync(f.archive);mkdirSync(f.archive);assert.deepEqual(inspect(f.args).evidence.archive,{status:'blocked'});
 assert.deepEqual(inspect({...f.args,archivePin:{sequence:1,actionHash:'../target'}}),{status:'blocked'});
});
test('substituting evidence changes its fingerprint, even if bytes are the same',t=>{
 const f=fixture(t);writeFileSync(f.lock,'same');const a=inspect(f.args).evidence.lock;
 renameSync(f.lock,f.lock+'.old');writeFileSync(f.lock,'same');
 const b=inspect(f.args).evidence.lock;assert.equal(a.sha256,b.sha256);assert.notDeepEqual(a.identity,b.identity);
 writeFileSync(f.lock,'other');const c=inspect(f.args).evidence.lock;assert.notEqual(c.sha256,b.sha256);assert.equal(readFileSync(f.lock,'utf8'),'other');
});
