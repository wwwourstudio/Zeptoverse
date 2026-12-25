import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,renameSync,symlinkSync,linkSync,existsSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {withCooperativeFixtureLease,reviewStoppedFixtureExclusively} from './cooperative-fixture-lease.mjs';
const denied=r=>assert.deepEqual(r,{status:'blocked'});
const url=new URL('./cooperative-fixture-lease.mjs',import.meta.url).href;
const fixture=t=>{const d=mkdtempSync(join(tmpdir(),'zv-cooperative-lease-'));t.after(()=>rmSync(d,{recursive:true,force:true}));const p=join(d,'outbox');writeFileSync(p,'inert');return p;};
const attempt=p=>spawnSync(process.execPath,['--input-type=module','-e',`import {withCooperativeFixtureLease as lock} from ${JSON.stringify(url)};console.log(JSON.stringify(lock(process.argv[1],()=>({status:'checked'}))));`,p],{encoding:'utf8',timeout:5000});
test('separate process cannot acquire while parent descriptor holds flock; release follows return',t=>{
 const p=fixture(t);
 assert.deepEqual(withCooperativeFixtureLease(p,()=>{
  const c=attempt(p);assert.equal(c.status,0);denied(JSON.parse(c.stdout));return {status:'checked'};
 }),{status:'checked'});
 const c=attempt(p);assert.equal(c.status,0);assert.deepEqual(JSON.parse(c.stdout),{status:'checked'});
});
test('actual SIGKILL releases kernel lease, but stale evidence persists and is not authority',t=>{
 const p=fixture(t);
 const c=spawnSync(process.execPath,['--input-type=module','-e',`import {withCooperativeFixtureLease as lock} from ${JSON.stringify(url)};import {writeFileSync as w} from 'node:fs';const p=process.argv[1];lock(p,()=>{w(p+'.stage.lock','',{flag:'wx'});w(p+'.transition-journal','{"inert":true}',{flag:'wx'});process.kill(process.pid,'SIGKILL');});`,p],{encoding:'utf8',timeout:5000});
 assert.equal(c.error,undefined);assert.equal(c.signal,'SIGKILL');
 assert.deepEqual(withCooperativeFixtureLease(p,()=>({status:'checked'})),{status:'checked'});
 denied(reviewStoppedFixtureExclusively({outboxPath:p}));
 assert.ok(existsSync(p+'.stage.lock'));assert.equal(readFileSync(p+'.transition-journal','utf8'),'{"inert":true}');
});
test('path replacement, symlink, hardlink and thrown checks block; no implicit cleanup',t=>{
 const p=fixture(t);denied(withCooperativeFixtureLease(p,()=>{throw Error('fixture check failed');}));
 assert.deepEqual(withCooperativeFixtureLease(p,()=>({status:'checked'})),{status:'checked'});
 denied(withCooperativeFixtureLease(p,()=>{renameSync(p,p+'.original');writeFileSync(p,'inert');return {status:'checked'};}));assert.ok(existsSync(p+'.original'));
 symlinkSync(p,p+'.symlink');denied(withCooperativeFixtureLease(p+'.symlink',()=>({status:'checked'})));
 linkSync(p,p+'.hardlink');denied(withCooperativeFixtureLease(p,()=>({status:'checked'})));
});
