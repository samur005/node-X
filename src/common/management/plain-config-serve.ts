import { digest,jsonWire } from './plain-vless-recovery';
function refuse():never{throw new Error('PLAIN_CONFIG_SERVE_REFUSED');}
export class PlainConfigServeWitness {
 private active:{lease:object;expected:string;reads:number;invalid:boolean}|null=null;
 public arm(lease:object,expected:string,config:unknown):void {
  if(this.active||!config||digest(jsonWire(config))!==expected)refuse();
  this.active={lease,expected,reads:0,invalid:false};
 }
 public observe(config:unknown):void {
  const a=this.active;if(!a)return;
  try{if(a.invalid||!config||digest(jsonWire(config))!==a.expected||++a.reads>16)refuse();}
  catch(error){a.invalid=true;throw error;}
 }
 public finish(lease:object,expected:string,config:unknown):number {
  const a=this.active;if(!a||a.invalid||a.lease!==lease||a.expected!==expected||a.reads<1||a.reads>16||!config||digest(jsonWire(config))!==expected)refuse();
  this.active=null;return a.reads;
 }
}
