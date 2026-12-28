import {createPrivateKey,createPublicKey,X509Certificate} from 'node:crypto';
import {isIP} from 'node:net';
import {digest,jsonWire} from './plain-vless-recovery';
import {exactSidecars,type CombinedSidecars} from './combined-runtime-receipt';
import {validateMixedChallenge,checkMixedReceipt,type MixedRuntimeChallenge,type MixedRuntimeReceipt} from './mixed-runtime-receipt';

function refuse():never{throw Error('FLEET_RUNTIME_REFUSED');}
const families=['qwdtt','mieru','awg','olcrtc','singbox'] as const;
export type FleetFamily=typeof families[number];
type Row=Record<string,unknown>;
function object(v:unknown,required:string[],optional:string[]=[]):Row{if(!v||typeof v!=='object'||Array.isArray(v)||![Object.prototype,null].includes(Object.getPrototypeOf(v)))return refuse();const r=v as Row;if(required.some(k=>!Object.hasOwn(r,k))||Object.keys(r).some(k=>!required.includes(k)&&!optional.includes(k)))return refuse();return r;}
function str(v:unknown,max=512,empty=false):string{if(typeof v!=='string'||(!empty&&!v.length)||Buffer.byteLength(v)>max||/[\x00-\x1f\x7f]/.test(v))return refuse();return v;}
function num(v:unknown,min:number,max:number):number{if(typeof v!=='number'||!Number.isSafeInteger(v)||v<min||v>max)return refuse();return v;}
function bool(v:unknown):void{if(typeof v!=='boolean')refuse();}
function key32(v:unknown):string{const s=str(v,44);if(!/^[A-Za-z0-9+/]{43}=$/.test(s)||Buffer.from(s,'base64').toString('base64')!==s||Buffer.from(s,'base64').length!==32)refuse();return s;}
function array(v:unknown):unknown[]{if(!Array.isArray(v)||v.length>50000)return refuse();return v;}
function unique(a:string[]):void{if(new Set(a).size!==a.length)refuse();}
function pem(v:unknown):void{
 const t=object(v,['enabled','certificate','key'],['serverName','alpn']);if(t.enabled!==true||typeof t.certificate!=='string'||typeof t.key!=='string'||Buffer.byteLength(t.certificate)>1024*1024||Buffer.byteLength(t.key)>65536)refuse();
 try{const c=new X509Certificate(t.certificate),k=createPublicKey(createPrivateKey(t.key));if(!c.publicKey.equals(k)||Date.parse(c.validFrom)>Date.now()||Date.parse(c.validTo)<=Date.now())refuse();}catch{refuse();}
 if(t.serverName!==undefined)str(t.serverName,253);
 if(t.alpn!==undefined)for(const a of array(t.alpn))str(a,64);
}
const awgRequired=['listenPort','privateKey','publicKey','subnet','mtu','dns','keepalive','allowedIps','version','obfuscation'];
const awgNumerics=['jc','jmin','jmax','s1','s2','s3','s4'];
const awgString=['h1','h2','h3','h4','i1','i2','i3','i4','i5','headerProtectionKey','contentPaddingAddition','rekeyAfterTime','rekeyTimeout','rejectAfterTime','keepaliveTimeout','maxHandshakeAttempts'];
function awg(v:unknown):Row{const a=object(v,['enabled','instance','peers']);if(a.enabled!==true)refuse();const i=object(a.instance,awgRequired,['listen','endpoint']);num(i.listenPort,1,65535);key32(i.privateKey);key32(i.publicKey);const subnet=str(i.subnet,64);if(!/^([0-9.]+)\/(1[6-9]|2[0-9])$/.test(subnet)||isIP(subnet.split('/')[0])!==4)refuse();
 num(i.mtu,0,1500);num(i.keepalive,0,65535);str(i.dns,256);str(i.allowedIps,512);if(i.listen!==undefined&&isIP(str(i.listen,64))===0)refuse();if(i.endpoint!==undefined)str(i.endpoint,512);
 if(!['1.0','1.5','2.0','2.5','3.0','3.1'].includes(str(i.version,8)))refuse();
 const ob=object(i.obfuscation,['jc','jmin','jmax','s1','s2','h1','h2','h3','h4'],[...awgNumerics,...awgString,'randomTrailers','disableCookies']);for(const k of awgNumerics)if(ob[k]!==undefined)num(ob[k],0,65535);for(const k of awgString)if(ob[k]!==undefined)str(ob[k],4096,true);
 for(const k of ['randomTrailers','disableCookies'])if(ob[k]!==undefined)bool(ob[k]);if(ob.headerProtectionKey)key32(ob.headerProtectionKey);
 const peers=array(a.peers).map(v=>{const p=object(v,['publicKey','address','enabled'],['presharedKey']);key32(p.publicKey);if(p.presharedKey!==undefined)key32(p.presharedKey);if(p.enabled!==true||isIP(str(p.address,64))!==4)refuse();return p;});unique(peers.map(p=>p.publicKey as string));unique(peers.map(p=>p.address as string));return a;
}
const combos:Record<string,string[]>={jitsi:['datachannel','vp8channel','seichannel','videochannel'],telemost:['vp8channel','videochannel'],wbstream:['vp8channel','seichannel','videochannel','datachannel'],salutejazz:['datachannel'],vkcalls:['vp8channel'],mtslink:['vp8channel'],max:['datachannel']};
function rtc(v:unknown):Row{const a=object(v,['enabled','instance','keys']);if(a.enabled!==true)refuse();const i=object(a.instance,['provider','transport','roomId','statsPort'],['jitsiInstance','authToken','dns','maxSessionDuration','dtlsProfile','vp8','sei','video','debug']);
 const provider=str(i.provider,32),transport=str(i.transport,32);if(!combos[provider]?.includes(transport))refuse();str(i.roomId,2048);num(i.statsPort,1024,65535);
 for(const k of ['jitsiInstance','authToken','dns','maxSessionDuration','dtlsProfile'])if(i[k]!==undefined)str(i[k],8192);if(i.debug!==undefined)bool(i.debug);
 for(const [name,allowed] of [['vp8',['fps','batchSize']],['sei',['fps','batchSize','fragmentSize','ackTimeoutMs']],['video',['width','height','fps','qrSize','tileModule','tileRs','codec','qrRecovery']]] as const)if(i[name]!==undefined){const o=object(i[name],[],[...allowed]);for(const k of Object.keys(o)){if(k==='codec'){if(o[k]!=='qrcode'&&o[k]!=='tile')refuse();}else if(k==='qrRecovery'){if(!['low','medium','high','highest'].includes(str(o[k],16)))refuse();}else num(o[k],1,10000000);}}
 const keys=array(a.keys).map(v=>{const k=object(v,['id','key']);str(k.id,64);if(!/^[0-9a-f]{64}$/.test(str(k.key,64)))refuse();return k;});if(!keys.length)refuse();unique(keys.map(k=>k.id as string));unique(keys.map(k=>k.key as string));return a;
}
function inbound(v:unknown,kind:'anytls'|'naive'):Row{const i=object(v,['listen','listenPort','users','tls',kind==='anytls'?'paddingScheme':'network'],kind==='naive'?['quicCongestionControl']:[]);
 if(isIP(str(i.listen,64))===0)refuse();num(i.listenPort,1,65535);if(i.listenPort===443)refuse();pem(i.tls);
 const users=array(i.users).map(v=>{const u=object(v,['name','password']);str(u.name,256);str(u.password,512);if(kind==='naive'&&String(u.name).includes(':'))refuse();return u;});if(!users.length)refuse();unique(users.map(u=>u.name as string));if(kind==='anytls')unique(users.map(u=>u.password as string));
 if(kind==='anytls'){for(const p of array(i.paddingScheme))str(p,512);}else{if(!['tcp','udp','both'].includes(str(i.network,8)))refuse();if(i.quicCongestionControl!==undefined&&!['bbr','cubic','reno'].includes(str(i.quicCongestionControl,16)))refuse();}
 return i;
}
function sing(v:unknown):Row{const a=object(v,['enabled','anytls'],['naive']);if(a.enabled!==true)refuse();if(a.anytls!==null)inbound(a.anytls,'anytls');if(a.naive!==undefined&&a.naive!==null)inbound(a.naive,'naive');if(a.anytls===null&&!a.naive)refuse();return a;}
export interface ExactFleetMaterial extends CombinedSidecars{awg:Row|null;olcrtc:Row|null;singbox:Row|null}
export function exactFleetMaterial(v:unknown):ExactFleetMaterial{
 const r=object(v,[...families]);const first=r.qwdtt===null&&r.mieru===null?{qwdtt:null,mieru:null}:exactSidecars({qwdtt:r.qwdtt,mieru:r.mieru});
 const s={...first,awg:r.awg===null?null:awg(r.awg),olcrtc:r.olcrtc===null?null:rtc(r.olcrtc),singbox:r.singbox===null?null:sing(r.singbox)};
 if(!Object.values(s).some(v=>v!==null))refuse();return s;
}
export interface FleetChallenge{version:4;xray:MixedRuntimeChallenge;sidecarDigest:string;requestDigest:string}
export function fleetChallengeFor(body:unknown,xray:MixedRuntimeChallenge,raw:unknown):FleetChallenge{
 validateMixedChallenge(body,xray);const s=exactFleetMaterial(jsonWire(raw));const ports:number[]=[];const add=(x:unknown)=>{const p=num(x,1,65535);if(p===2222||ports.includes(p))refuse();ports.push(p);};
 if(s.qwdtt){add(s.qwdtt.wgPort);for(const a of [s.qwdtt.listenAddr,s.qwdtt.listenRaw,s.qwdtt.listenDirect])if(a)add(Number(a.slice(a.lastIndexOf(':')+1)));}
 if(s.mieru)add(s.mieru.listenPort);if(s.awg)add((s.awg.instance as Row).listenPort);if(s.olcrtc)add((s.olcrtc.instance as Row).statsPort);
 if(s.singbox?.anytls)add((s.singbox.anytls as Row).listenPort);if(s.singbox?.naive)add((s.singbox.naive as Row).listenPort);
 const inbounds=(body as {xrayConfig:{inbounds:{port:unknown}[]}}).xrayConfig.inbounds;if(!Array.isArray(inbounds)||inbounds.some(i=>ports.includes(Number(i.port))))refuse();
 const c={version:4 as const,xray,sidecarDigest:digest(s)};return{...c,requestDigest:digest({...c,body:jsonWire(body),sidecars:s})};
}
export function validateFleetChallenge(body:unknown,sidecars:unknown,raw:unknown):FleetChallenge{const r=object(raw,['version','xray','sidecarDigest','requestDigest']);if(r.version!==4)refuse();const c=fleetChallengeFor(body,r.xray as MixedRuntimeChallenge,sidecars);if(digest(c)!==digest(r))refuse();return c;}
export interface FleetSidecarWitness{family:FleetFamily;enabled:boolean;configDigest:string;pid:number|null;startTicks:string|null;binaryDigest:string|null;observedDigest:string|null}
export interface FleetReceipt extends FleetChallenge{xrayReceipt:MixedRuntimeReceipt;sidecarWitnesses:FleetSidecarWitness[]}
/** Exact fixture artifact pins. Production distribution still needs separately
 * qualified root-managed image attestation; a caller does not choose pins. */
export const fleetFixtureBinaryDigests:Readonly<Record<FleetFamily,string>>=Object.freeze({
 qwdtt:'ebf60c818b317ac42326434d16f3c482b2ede6b841f11b99c37f5c7e1e4499b5',
 mieru:'37917e691ad1c11d03bfe8054095c48d8579152adc868b8d598d2b510ccd4901',
 awg:'bfd6f546bf295165d33f4ca40049d05351c6b85f7d1eeaf617342eded7b3413e',
 olcrtc:'3456ffb3b3be7cc7fa5549dcc4857c0d2ba552e70361fba6cc49d9b3d461e7d4',
 singbox:'7de6d43a67351318bcc2b01acd0d742b91f79c30179e2fd2c836f6e0e2576259',
});
export function checkFleetReceipt(body:unknown,sidecars:unknown,challenge:FleetChallenge,raw:unknown):FleetReceipt{
 const c=validateFleetChallenge(body,sidecars,challenge),s=exactFleetMaterial(sidecars),r=object(raw,['version','xray','sidecarDigest','requestDigest','xrayReceipt','sidecarWitnesses']);if(r.version!==4||digest(r.xray)!==digest(c.xray)||r.sidecarDigest!==c.sidecarDigest||r.requestDigest!==c.requestDigest||!Array.isArray(r.sidecarWitnesses)||r.sidecarWitnesses.length!==families.length)refuse();
 checkMixedReceipt(body,c.xray,r.xrayReceipt,c.xray.assetGeneration);
 for(let i=0;i<families.length;i++){const f=families[i],v=s[f],w=object(r.sidecarWitnesses[i],['family','enabled','configDigest','pid','startTicks','binaryDigest','observedDigest']);if(w.family!==f||w.enabled!==(v!==null)||w.configDigest!==digest(v))refuse();
  if(v===null){if(w.pid!==null||w.startTicks!==null||w.binaryDigest!==null||w.observedDigest!==null)refuse();}
  else if(!Number.isSafeInteger(w.pid)||Number(w.pid)<1||typeof w.startTicks!=='string'||!/^[1-9][0-9]{0,20}$/.test(w.startTicks)||w.binaryDigest!==fleetFixtureBinaryDigests[f]||typeof w.observedDigest!=='string'||!/^[0-9a-f]{64}$/.test(w.observedDigest))refuse();
 }return r as unknown as FleetReceipt;
}
