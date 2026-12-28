import { isIP } from 'node:net';
import { digest,jsonWire } from './plain-vless-recovery';
import { validateMixedChallenge,type MixedRuntimeChallenge,type MixedRuntimeReceipt,checkMixedReceipt } from './mixed-runtime-receipt';
function refuse():never{throw Error('COMBINED_RUNTIME_REFUSED');}
function object(v:unknown,keys:string[],optional:string[]=[]):Record<string,unknown>{
 if(!v||typeof v!=='object'||Array.isArray(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return refuse();const r=v as Record<string,unknown>;
 if(keys.some(k=>!Object.hasOwn(r,k))||Object.keys(r).some(k=>!keys.includes(k)&&!optional.includes(k)))return refuse();return r;
}
function text(v:unknown,max:number,empty=false):string{if(typeof v!=='string'||(!empty&&!v.length)||Buffer.byteLength(v)>max||/[\x00-\x1f\x7f]/.test(v))return refuse();return v;}
function integer(v:unknown,min:number,max:number):number{if(typeof v!=='number'||!Number.isSafeInteger(v)||v<min||v>max)return refuse();return v;}
function boolean(v:unknown):boolean{if(typeof v!=='boolean')return refuse();return v;}
function endpoint(v:unknown,empty=false):string{const s=text(v,128,empty);if(empty&&!s)return s;const m=/^(\d+\.\d+\.\d+\.\d+|\[[0-9a-fA-F:]+\]):([1-9][0-9]{0,4})$/.exec(s);if(!m||!isIP(m[1].replace(/^\[|\]$/g,''))||Number(m[2])>65535)return refuse();return s;}
export interface CombinedQwdtt {enabled:true;listenAddr:string;wgPort:number;dns:string;listenRaw:string;listenDirect:string;mainPassword:string;users:{username:string;password:string;label:string;maxDevices:number;expiresAt:number;isDeactivated:boolean}[]}
export interface CombinedMieru {enabled:true;listen:string;listenPort:number;transport:'TCP'|'UDP';users:{name:string;password:string}[];mtu?:number;userHintIsMandatory?:boolean;trafficPattern?:{seed:number;unlockAll?:boolean}}
export interface CombinedSidecars {qwdtt:CombinedQwdtt|null;mieru:CombinedMieru|null}
export function exactSidecars(raw:unknown):CombinedSidecars{
 const o=object(raw,['qwdtt','mieru']);let q:CombinedQwdtt|null=null,m:CombinedMieru|null=null;
 if(o.qwdtt!==null){const x=object(o.qwdtt,['enabled','listenAddr','wgPort','dns','listenRaw','listenDirect','mainPassword','users']);if(x.enabled!==true||!Array.isArray(x.users)||x.users.length>50000)return refuse();
  const passwords=new Set<string>(),names=new Set<string>(),main=text(x.mainPassword,512);const users=x.users.map(raw=>{const u=object(raw,['username','password','label','maxDevices','expiresAt','isDeactivated']),username=text(u.username,256),password=text(u.password,512);
   if(password===main||['__proto__','constructor','prototype'].includes(password)||passwords.has(password)||names.has(username))return refuse();passwords.add(password);names.add(username);
   return {username,password,label:text(u.label,256),maxDevices:integer(u.maxDevices,0,2147483647),expiresAt:integer(u.expiresAt,0,Number.MAX_SAFE_INTEGER),isDeactivated:boolean(u.isDeactivated)};});
  const listenAddr=endpoint(x.listenAddr),listenRaw=endpoint(x.listenRaw,true),listenDirect=endpoint(x.listenDirect,true),wgPort=integer(x.wgPort,1,65535);
  const ports=[listenAddr,listenRaw,listenDirect].filter(Boolean).map(s=>Number(s.slice(s.lastIndexOf(':')+1)));if(new Set([...ports,wgPort]).size!==ports.length+1)return refuse();
  const dns=text(x.dns,256);if(dns.trim()!==dns||!dns.length)return refuse();q={enabled:true,listenAddr,listenRaw,listenDirect,wgPort,dns,mainPassword:main,users};
 }
 if(o.mieru!==null){const x=object(o.mieru,['enabled','listen','listenPort','transport','users'],['mtu','userHintIsMandatory','trafficPattern']);if(x.enabled!==true||!Array.isArray(x.users)||!x.users.length||x.users.length>50000||x.transport!=='TCP'&&x.transport!=='UDP')return refuse();
  const users=x.users.map(raw=>{const u=object(raw,['name','password']);const name=text(u.name,64),password=text(u.password,64);if(name!==name.trim())return refuse();return {name,password};});if(new Set(users.map(u=>u.name)).size!==users.length)return refuse();
  const listen=text(x.listen,64,true);if(listen&&isIP(listen)===0)return refuse();const listenPort=integer(x.listenPort,1,65535);if(listenPort===443)return refuse();m={enabled:true,listen,listenPort,transport:x.transport,users};
  if(Object.hasOwn(x,'mtu'))m.mtu=integer(x.mtu,1280,1500);if(Object.hasOwn(x,'userHintIsMandatory'))m.userHintIsMandatory=boolean(x.userHintIsMandatory);
  if(Object.hasOwn(x,'trafficPattern')){const p=object(x.trafficPattern,['seed'],['unlockAll']);m.trafficPattern={seed:integer(p.seed,-2147483648,2147483647)};if(Object.hasOwn(p,'unlockAll'))m.trafficPattern.unlockAll=boolean(p.unlockAll);}
 }
 if(q===null&&m===null)return refuse();if(q&&m){const qp=[q.listenAddr,q.listenRaw,q.listenDirect].filter(Boolean).map(s=>Number(s.slice(s.lastIndexOf(':')+1)));if(qp.includes(m.listenPort)||q.wgPort===m.listenPort)return refuse();}
 return {qwdtt:q,mieru:m};
}
export interface CombinedChallenge {version:3;xray:MixedRuntimeChallenge;sidecarDigest:string;requestDigest:string}
export function combinedChallengeFor(body:unknown,xray:MixedRuntimeChallenge,sidecars:unknown):CombinedChallenge{
 validateMixedChallenge(body,xray);const material=exactSidecars(jsonWire(sidecars));
 const cfg=object(object(body,['xrayConfig','internals']).xrayConfig,[],Object.keys((body as {xrayConfig:object}).xrayConfig));
 if(!Array.isArray(cfg.inbounds))return refuse();const ports=new Set<number>();for(const i of cfg.inbounds){const port=(i as {port:unknown}).port;const n=typeof port==='string'&&/^[1-9][0-9]{0,4}$/.test(port)?Number(port):port;ports.add(integer(n,1,65535));}
 const q=material.qwdtt,m=material.mieru;const sidePorts=q?[q.wgPort,...[q.listenAddr,q.listenRaw,q.listenDirect].filter(Boolean).map(s=>Number(s.slice(s.lastIndexOf(':')+1)))]:[];if(m)sidePorts.push(m.listenPort);if(sidePorts.some(port=>ports.has(port)||port===2222))return refuse();
 const base={version:3 as const,xray,sidecarDigest:digest(material)};return {...base,requestDigest:digest({...base,body:jsonWire(body),sidecars:material})};
}
export function validateCombinedChallenge(body:unknown,sidecars:unknown,value:unknown):CombinedChallenge{
 const r=object(value,['version','xray','sidecarDigest','requestDigest']);if(r.version!==3)return refuse();const c=combinedChallengeFor(body,r.xray as MixedRuntimeChallenge,sidecars);if(digest(c)!==digest(r))return refuse();return c;
}
export type SidecarWitness={family:'qwdtt'|'mieru';enabled:boolean;configDigest:string;pid:number|null;startTicks:string|null;binaryDigest:string|null;observedDigest:string|null};
export interface CombinedReceipt extends CombinedChallenge {xrayReceipt:MixedRuntimeReceipt;sidecarWitnesses:SidecarWitness[]}
export function checkCombinedReceipt(body:unknown,sidecars:unknown,challenge:CombinedChallenge,receipt:unknown):CombinedReceipt{
 const c=validateCombinedChallenge(body,sidecars,challenge),expected=exactSidecars(sidecars),r=object(receipt,['version','xray','sidecarDigest','requestDigest','xrayReceipt','sidecarWitnesses']);
 if(r.version!==3||digest(r.xray)!==digest(c.xray)||r.sidecarDigest!==c.sidecarDigest||r.requestDigest!==c.requestDigest||!Array.isArray(r.sidecarWitnesses)||r.sidecarWitnesses.length!==2)return refuse();
 checkMixedReceipt(body,c.xray,r.xrayReceipt,c.xray.assetGeneration);
 for(let i=0;i<2;i++){const family=i===0?'qwdtt':'mieru',w=object(r.sidecarWitnesses[i],['family','enabled','configDigest','pid','startTicks','binaryDigest','observedDigest']);const config=expected[family];
  if(w.family!==family||w.enabled!==(config!==null)||w.configDigest!==digest(config))return refuse();
  if(config===null){if(w.pid!==null||w.startTicks!==null||w.binaryDigest!==null||w.observedDigest!==null)return refuse();}
  else{const binary=family==='qwdtt'?'ebf60c818b317ac42326434d16f3c482b2ede6b841f11b99c37f5c7e1e4499b5':'37917e691ad1c11d03bfe8054095c48d8579152adc868b8d598d2b510ccd4901';if(!Number.isSafeInteger(w.pid)||Number(w.pid)<1||typeof w.startTicks!=='string'||!/^[1-9][0-9]{0,20}$/.test(w.startTicks)||w.binaryDigest!==binary||typeof w.observedDigest!=='string'||!/^[0-9a-f]{64}$/.test(w.observedDigest))return refuse();}
 }
 return r as unknown as CombinedReceipt;
}
