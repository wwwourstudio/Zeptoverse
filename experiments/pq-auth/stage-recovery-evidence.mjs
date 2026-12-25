// TEST ONLY. Non-mutating evidence inventory for independently authorized,
// stopped-writer fixture review. No owner/death/pin inference or recovery.
import {constants,openSync,closeSync,readSync,lstatSync,fstatSync} from 'node:fs';
import {createHash} from 'node:crypto';
const CAP=4*1024*1024;
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const regular=s=>s.isFile()&&s.nlink===1n;
const same=(a,b)=>regular(a)&&regular(b)&&['dev','ino','size','mtimeNs','ctimeNs'].every(k=>a[k]===b[k]);
const blocked=()=>({status:'blocked'});
function observe(path){
 let fd;
 try{
  let pre;
  try{pre=lstatSync(path,{bigint:true});}catch(e){return e.code==='ENOENT'?{status:'absent'}:blocked();}
  if(!regular(pre)||pre.size>BigInt(CAP))return blocked();
  fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const own=fstatSync(fd,{bigint:true});
  if(!same(pre,own))return blocked();
  const bytes=Buffer.alloc(Number(own.size));
  let used=0;
  while(used<bytes.length){const n=readSync(fd,bytes,used,bytes.length-used,null);if(!n)return blocked();used+=n;}
  if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)return blocked();
  if(!same(own,fstatSync(fd,{bigint:true}))||!same(own,lstatSync(path,{bigint:true})))return blocked();
  let format='noncanonical-or-partial';
  if(bytes.length===0)format='empty';
  else try{
   const parsed=JSON.parse(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes));
   if(parsed&&typeof parsed==='object'&&!Array.isArray(parsed)&&bytes.equals(Buffer.from(JSON.stringify(parsed))))format='canonical-object-unverified';
  }catch{}
  return {status:'review-required',identity:{device:String(own.dev),inode:String(own.ino)},bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex'),format};
 }catch{return blocked();}
 finally{if(fd!==undefined)try{closeSync(fd);}catch{}}
}
export function inspectStageRecoveryEvidence(args={}){
 if(!args||typeof args!=='object'||Array.isArray(args))return blocked();
 const {outboxPath,archivePin}=args;
 if(typeof outboxPath!=='string'||outboxPath.length===0||outboxPath.includes('\0'))return blocked();
 if(archivePin!==undefined&&(!archivePin||!Number.isSafeInteger(archivePin.sequence)||archivePin.sequence<1||!hex(archivePin.actionHash)))return blocked();
 const journal=outboxPath+'.transition-journal';
 const evidence={lock:observe(outboxPath+'.stage.lock'),journal:observe(journal)};
 if(archivePin!==undefined)evidence.archive=observe(journal+'.archive-'+archivePin.sequence+'-'+archivePin.actionHash);
 // These are separate observations, not an atomic snapshot or proof of absence.
 // Return no bytes, PID claims, or permission to remove/overwrite anything.
 return {status:'review-required',evidence};
}
