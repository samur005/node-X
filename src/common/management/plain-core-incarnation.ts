import { readFile,readlink,realpath } from 'node:fs/promises';
import { ExpectedVlessInbound, verifyDecodedUsers } from './plain-vless-recovery';
export interface PlainCoreStatus{up:boolean;pid:number|null;raw:string}
export interface PlainCoreIncarnation{pid:number;startTicks:string;coreVersion:'26.11.9'}
export interface PlainCoreProcess{getStatus():Promise<PlainCoreStatus>;getCoreVersion():Promise<string|null>}
function refuse():never{throw new Error('PLAIN_CORE_PROOF_REFUSED');}
export function processStartTicks(raw:string):string{
 const end=raw.lastIndexOf(')');if(end<1)refuse();const fields=raw.slice(end+1).trim().split(/\s+/);const v=fields[19];if(!v||! /^[1-9][0-9]{0,20}$/.test(v))refuse();return v;
}
export function requireCoreStopped(status:PlainCoreStatus):void{
 if(status.up||status.pid!==null||!/^false\s+(?:-1|0)$/.test(status.raw))refuse();
}
export async function readPlainCoreIncarnation(core:PlainCoreProcess):Promise<PlainCoreIncarnation>{
 const status=await core.getStatus();if(!status.up||!Number.isSafeInteger(status.pid)||Number(status.pid)<1||!/^true\s+[1-9][0-9]*$/.test(status.raw)||Number(status.raw.split(/\s+/)[1])!==status.pid)refuse();const pid=status.pid!;
 const exe=await readlink(`/proc/${pid}/exe`);if(exe!=='/usr/local/bin/xray'||await realpath('/usr/local/bin/rw-core')!==exe||await core.getCoreVersion()!=='26.11.9')refuse();
 const ticks=processStartTicks(await readFile(`/proc/${pid}/stat`,'utf8'));const after=await core.getStatus();if(!after.up||after.pid!==pid||after.raw!==status.raw||processStartTicks(await readFile(`/proc/${pid}/stat`,'utf8'))!==ticks||await readlink(`/proc/${pid}/exe`)!==exe)refuse();
 return {pid,startTicks:ticks,coreVersion:'26.11.9'};
}
export function sameCore(a:PlainCoreIncarnation,b:PlainCoreIncarnation):boolean{return a.pid===b.pid&&a.startTicks===b.startTicks&&a.coreVersion===b.coreVersion;}
export async function verifyEveryInbound(expected:ExpectedVlessInbound[],get:(tag:string)=>Promise<{isOk:boolean;data?:{users:unknown}}>):Promise<void>{
 // Query the actual Xray gRPC user table for every configured VLESS inbound,
 // including empty inbounds. No partial result/no weak membership hash counts.
 for(const i of expected){const actual=await get(i.tag);if(actual.isOk!==true||!actual.data)refuse();verifyDecodedUsers(i,actual.data.users);}
}
