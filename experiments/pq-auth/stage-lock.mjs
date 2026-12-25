// TEST ONLY. Shared lock identity checks for cooperating fixture processes.
// No stale-lock takeover: inode identity is evidence for manual review, not
// proof that a writer is dead. Path replacement races by uncooperative
// processes cannot be excluded with these portable filesystem operations.
import {fstatSync,lstatSync,unlinkSync,closeSync} from 'node:fs';
const identity=s=>s.isFile()&&s.nlink===1n?{device:String(s.dev),inode:String(s.ino)}:null;
const same=(a,b)=>a!==null&&b!==null&&a.device===b.device&&a.inode===b.inode;
export function reviewStageLock(path){
 try{
  const id=identity(lstatSync(path,{bigint:true}));
  return id?{status:'review-required',identity:id}:{status:'blocked'};
 }catch(e){return e.code==='ENOENT'?{status:'absent'}:{status:'blocked'};}
}
export function releaseOwnedStageLock(path,fd){
 let ok=false;
 try{
  const own=identity(fstatSync(fd,{bigint:true}));
  const present=reviewStageLock(path);
  if(present.status==='review-required'&&same(own,present.identity)){
   unlinkSync(path);ok=true;
  }
 }catch{}
 finally{try{closeSync(fd);}catch{ok=false;}}
 return ok;
}
