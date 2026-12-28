import {digest} from './plain-vless-recovery';
import type {PrivateMarker} from './plain-private-operation';
import type {PlainPrivateAction} from './plain-private-wire';
function refuse():never{throw Error('PLAIN_AUTHORITY_EPOCH_REFUSED');}
const staticIdentity=(m:PrivateMarker)=>({operationId:m.operationId,nodeUuid:m.nodeUuid,scopeDigest:m.scopeDigest,address:m.address,serverPin:m.serverPin,caPin:m.caPin,clientPin:m.clientPin,jwtPin:m.jwtPin});
// This only admits an independently root-installed successor. Wire MAC,
// exact mTLS peer/issuer and time checks MUST run before this call.
export class PlainAuthorityEpochGate{
 private last:PrivateMarker|null=null;
 private readonly nonces=new Set<string>();
 accept(m:PrivateMarker,action:PlainPrivateAction,nonce:string,busy:boolean):void{
  const prev=this.last;
  if(!prev){
    if(m.authorityEpoch!=='1'&&action!=='status')return refuse();
    this.last=m;
  }else if(digest(prev)!==digest(m)){
    if(busy||action!=='status'||digest(staticIdentity(prev))!==digest(staticIdentity(m))||
      BigInt(m.authorityEpoch)!==BigInt(prev.authorityEpoch)+1n||m.secret===prev.secret||
      m.issuedMs<prev.issuedMs||m.expiresMs<=prev.expiresMs)return refuse();
    this.last=m;this.nonces.clear();
  }
  if(this.nonces.has(nonce)||this.nonces.size>=256)return refuse();this.nonces.add(nonce);
 }
}
