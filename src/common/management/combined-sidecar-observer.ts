import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, readFile, readlink, realpath, readdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import { digest } from './plain-vless-recovery';
import { processStartTicks } from './plain-core-incarnation';
import type { CombinedQwdtt, CombinedMieru, SidecarWitness } from './combined-runtime-receipt';
import { buildMitaServerConfig } from '@integration-modules/mieru/mieru.config';

const QWDTT='/usr/local/bin/qwdtt',MITA='/usr/local/bin/mita';
const QDIR='/var/lib/remnawave/qwdtt',MDIR='/var/lib/remnawave/mieru';
const QSHA='ebf60c818b317ac42326434d16f3c482b2ede6b841f11b99c37f5c7e1e4499b5';
const MSHA='37917e691ad1c11d03bfe8054095c48d8579152adc868b8d598d2b510ccd4901';
function refuse():never{throw Error('COMBINED_SIDECAR_OBSERVATION_REFUSED');}
function object(v:unknown):Record<string,unknown>{if(!v||typeof v!=='object'||Array.isArray(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return refuse();return v as Record<string,unknown>;}
export function qwdttUserProjection(config:CombinedQwdtt,db:unknown):unknown{
 const raw=object(db),passwords=object(raw.passwords);if(Object.keys(passwords).length!==config.users.length)return refuse();
 const projected=config.users.map(u=>{
  if(!Object.hasOwn(passwords,u.password))return refuse();const p=object(passwords[u.password]);
  if(p.label!==u.label||(p.max_devices??0)!==u.maxDevices||(p.expires_at??0)!==u.expiresAt||(p.is_deactivated??false)!==u.isDeactivated)return refuse();
  // Device identities, allocation, cumulative counters belong to qWDTT and
  // are intentionally not frozen. Do not copy secret device or traffic data.
  return {password:u.password,label:u.label,maxDevices:u.maxDevices,expiresAt:u.expiresAt,isDeactivated:u.isDeactivated};
 });return projected;
}
function sha(bytes:Uint8Array){return createHash('sha256').update(bytes).digest('hex');}
async function readPrivateJson(file:string):Promise<unknown>{
 if(process.getuid?.()!==0)return refuse();let parent=dirname(file);const first=parent;
 for(;;){const s=await lstat(parent);if(!s.isDirectory()||s.isSymbolicLink()||s.uid!==0||(s.mode&0o022)!==0||(parent===first&&(s.mode&0o777)!==0o700))return refuse();if(parent==='/')break;parent=dirname(parent);}
 const f=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{const before=await f.stat();if(!before.isFile()||before.uid!==0||before.nlink!==1||(before.mode&0o022)!==0||before.size<1||before.size>16*1024*1024)return refuse();const raw=await f.readFile();const after=await f.stat(),path=await lstat(file);if(raw.length!==before.size||before.ino!==after.ino||before.dev!==after.dev||before.mtimeMs!==after.mtimeMs||before.ctimeMs!==after.ctimeMs||path.ino!==after.ino||path.dev!==after.dev||path.mtimeMs!==after.mtimeMs)return refuse();return JSON.parse(raw.toString('utf8'));}finally{await f.close();}
}
interface SidecarStatus {enabled:boolean;running:boolean;pid:number;binary:string;error?:string;version?:string}
export interface SidecarObservedPort{status():SidecarStatus;ready?():boolean;}
async function processIdentity(pid:number,binary:string,pinned:string){
 if(!Number.isSafeInteger(pid)||pid<1||await realpath(binary)!==binary||await readlink(`/proc/${pid}/exe`)!==binary)return refuse();
 const ticks=processStartTicks(await readFile(`/proc/${pid}/stat`,'utf8'));if(sha(await readFile(binary))!==pinned)return refuse();
 if(processStartTicks(await readFile(`/proc/${pid}/stat`,'utf8'))!==ticks||await readlink(`/proc/${pid}/exe`)!==binary)return refuse();return {pid,startTicks:ticks,binaryDigest:pinned};
}
async function listenerOwned(pid:number,port:number):Promise<boolean>{
 const inodes=new Set<string>();for(const fd of await readdir(`/proc/${pid}/fd`)){try{const m=/^socket:\[([0-9]+)\]$/.exec(await readlink(`/proc/${pid}/fd/${fd}`));if(m)inodes.add(m[1]);}catch{}}
 const hex=port.toString(16).toUpperCase().padStart(4,'0');for(const file of ['/proc/net/udp','/proc/net/udp6']){try{for(const line of (await readFile(file,'utf8')).split('\n').slice(1)){const f=line.trim().split(/\s+/);if(f[1]?.endsWith(':'+hex)&&inodes.has(f[9]))return true;}}catch{}}return false;
}
export async function observeSidecar(family:'qwdtt'|'mieru',config:CombinedQwdtt|CombinedMieru|null,port:SidecarObservedPort,waitForStart=false):Promise<SidecarWitness>{
 const status=port.status(),configDigest=digest(config),binary=family==='qwdtt'?QWDTT:MITA,pinned=family==='qwdtt'?QSHA:MSHA;
 if(config===null){if(status.enabled||status.running||status.pid!==0)return refuse();return {family,enabled:false,configDigest,pid:null,startTicks:null,binaryDigest:null,observedDigest:null};}
 if(!status.enabled||!status.running||status.error||status.binary!==binary||family==='mieru'&&(status.version!=='3.40.0'||port.ready?.()!==true))return refuse();
 if(family==='qwdtt'){
  const q=config as CombinedQwdtt,p=Number(q.listenAddr.slice(q.listenAddr.lastIndexOf(':')+1)),deadline=Date.now()+(waitForStart?6500:0);
  while(!await listenerOwned(status.pid,p)){if(Date.now()>=deadline||!port.status().running||port.status().pid!==status.pid)return refuse();await new Promise(r=>setTimeout(r,100));}
 }
 const id=await processIdentity(status.pid,binary,pinned);let observed:unknown;
 if(family==='qwdtt'){
  const q=config as CombinedQwdtt,expected=['-listen',q.listenAddr,'-wg-port',String(q.wgPort),'-config-dir',QDIR,'-password',q.mainPassword,'-dns',q.dns.trim()];
  if(q.listenRaw.trim())expected.push('-listen-raw',q.listenRaw.trim());if(q.listenDirect.trim())expected.push('-listen-direct',q.listenDirect.trim());
  const argv=(await readFile(`/proc/${id.pid}/cmdline`)).toString().split('\0');if(argv.pop()!==''||argv.shift()!==QWDTT||digest(argv)!==digest(expected))return refuse();
  observed={argsDigest:digest(expected),usersDigest:digest(qwdttUserProjection(q,await readPrivateJson(QDIR+'/passwords.json')))};
 }else{
  const m=config as CombinedMieru,built=buildMitaServerConfig(m);if(built.error)return refuse();const actual=await readPrivateJson(MDIR+'/server.json');if(digest(actual)!==digest(built.config))return refuse();
  const argv=(await readFile(`/proc/${id.pid}/cmdline`)).toString().split('\0');if(argv.pop()!==''||argv.shift()!==MITA||digest(argv)!==digest(['run']))return refuse();
  const env=(await readFile(`/proc/${id.pid}/environ`)).toString().split('\0');if(env.filter(x=>x.startsWith('MITA_CONFIG_JSON_FILE=')).join('')!=='MITA_CONFIG_JSON_FILE='+MDIR+'/server.json'||env.filter(x=>x.startsWith('MITA_UDS_PATH=')).join('')!=='MITA_UDS_PATH='+MDIR+'/mita.sock')return refuse();
  observed={configDigest:digest(built.config)};
 }
 const again=await processIdentity(status.pid,binary,pinned),after=port.status();if(digest(again)!==digest(id)||!after.enabled||!after.running||after.pid!==id.pid||after.error||family==='mieru'&&port.ready?.()!==true)return refuse();
 return {family,enabled:true,configDigest,...id,observedDigest:digest(observed)};
}
