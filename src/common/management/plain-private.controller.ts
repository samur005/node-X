import { Body,Controller,Headers,HttpCode,Inject,Post,Req,UnauthorizedException,UseGuards,UseFilters } from '@nestjs/common';
import type { Request } from 'express';
import type { TLSSocket } from 'node:tls';
import { AuthGuard } from '@nestjs/passport';
import { HttpExceptionFilter } from '@common/exception';
import { XrayService } from '@modules/xray-core/xray.service';
import { PlainPrivateSession } from './plain-private-session';
import { PrivateOperationFiles,type PrivateMarker } from './plain-private-operation';
export const PLAIN_BOOT_IDENTITY=Symbol('plain-boot-identity');
// Unlike the legacy guard, never emit request headers on failed authentication.
class PrivateJwtGuard extends AuthGuard('registeredUserJWT') {}
@UseFilters(HttpExceptionFilter)
@UseGuards(PrivateJwtGuard)
@Controller('private/management')
export class PlainPrivateController{
 private readonly session:PlainPrivateSession;
 constructor(xray:XrayService,@Inject(PLAIN_BOOT_IDENTITY) identity:Pick<PrivateMarker,'operationId'|'scopeDigest'|'nodeUuid'>){
  this.session=new PlainPrivateSession(new PrivateOperationFiles(),xray,identity);
 }
 @HttpCode(200)
 @Post('plain-vless')
 async apply(@Req() req:Request,@Body() body:unknown,@Headers('x-rwx-plain-mac') signature:unknown){
  try{return await this.session.dispatch(req.socket as TLSSocket,body,signature);}catch{throw new UnauthorizedException('Private recovery unavailable');}
 }
}
