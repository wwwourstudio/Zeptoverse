// TEST ONLY: cooperative Linux fixture lease around authenticated review.
// Legacy staging does not participate. This never removes or repairs files,
// starts a writer, or returns an authorization/lease for later use.
import {openSync,closeSync,fstatSync,lstatSync,realpathSync,constants} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {verifyStoppedWriterReview} from './stopped-writer-review.mjs';
const blocked=()=>({status:'blocked'});
function identity(st){
 if(!st.isFile()||st.nlink!==1n)throw Error('Require single-link regular file');
 return st.dev+':'+st.ino;
}
// flock(2) locks the inherited open file description, not the helper PID.
// The parent keeps fd open synchronously across the whole review. No unlink.
export function withCooperativeFixtureLease(path,check){
 if(process.platform!=='linux'||typeof check!=='function')return blocked();
 let fd;
 try{
  if(typeof path!=='string'||realpathSync(path)!==path)return blocked();
  const original=identity(lstatSync(path,{bigint:true}));
  fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  const unchanged=()=>realpathSync(path)===path&&identity(fstatSync(fd,{bigint:true}))===original&&identity(lstatSync(path,{bigint:true}))===original;
  if(!unchanged())return blocked();
  const lock=spawnSync('/usr/bin/flock',['--nonblock','--exclusive','3'],{stdio:['ignore','ignore','ignore',fd],timeout:1000});
  if(lock.error||lock.status!==0||lock.signal||!unchanged())return blocked();
  const result=check();
  if(result===null||typeof result!=='object'||typeof result.then==='function'||!unchanged())return blocked();
  return result;
 }catch{return blocked();}
 finally{if(fd!==undefined)closeSync(fd);}
}
export function reviewStoppedFixtureExclusively(args={}){
 return withCooperativeFixtureLease(args?.outboxPath,()=>{
  const r=verifyStoppedWriterReview(args);
  return r.status==='authenticated-review-only'?{status:'coordinated-review-only',digest:r.digest}:blocked();
 });
}
