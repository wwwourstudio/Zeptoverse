// Test helper only, never imported by production. The parent supplies inert
// fixture public keys and test receipts over stdin. Kill this child after
// the selected evidence file and its parent directory have been fsynced.
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import {createPublicKey} from 'node:crypto';
const {op,target,args}=JSON.parse(fs.readFileSync(0,'utf8'));
const pub=s=>createPublicKey({key:Buffer.from(s,'base64'),type:'spki',format:'der'});
for(const role of ['payerContext','witnessScope','anchorScope']){
 const c=args[role].current;c.ed=pub(c.ed);c.pq=pub(c.pq);
}
for(const field of ['receiptWire','witnessWire','anchorWire'])if(args[field])args[field]=Buffer.from(args[field],'base64');
const open=fs.openSync,fsync=fs.fsyncSync;
let targetFD,seen=false;
fs.openSync=function(path,...rest){const fd=open.call(fs,path,...rest);if(path===target)targetFD=fd;return fd;};
fs.fsyncSync=function(fd){fsync.call(fs,fd);if(seen){process.kill(process.pid,'SIGKILL');}if(fd===targetFD)seen=true;};
syncBuiltinESMExports();
const {stageVerifiedTransition,finalizeVerifiedTransitionStage}=await import('./verified-transition-staging.mjs');
if(op==='stage')stageVerifiedTransition(args);
else if(op==='finalize')finalizeVerifiedTransitionStage(args);
throw Error('Expected process interruption did not occur');
