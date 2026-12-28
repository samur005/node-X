import { Body,Controller,Headers,HttpCode,Inject,Post,Req,UnauthorizedException,UseGuards,UseFilters } from '@nestjs/common';
import type { Request } from 'express';
import type { TLSSocket } from 'node:tls';
import { AuthGuard } from '@nestjs/passport';
import { HttpExceptionFilter } from '@common/exception';
import { XrayService } from '@modules/xray-core/xray.service';
import { MixedPrivateSession } from './mixed-private-session';
import { MixedPrivateOperationFiles,type MixedPrivateMarker } from './plain-private-operation';
export const MIXED_BOOT_IDENTITY=Symbol('mixed-boot-identity');
// Unlike the legacy guard, never emit request headers on failed authentication.
class PrivateJwtGuard extends AuthGuard('registeredUserJWT') {}
@UseFilters(HttpExceptionFilter)
@UseGuards(PrivateJwtGuard)
@Controller('private/management')
export class MixedPrivateController{
 private readonly session:MixedPrivateSession;
 constructor(xray:XrayService,@Inject(MIXED_BOOT_IDENTITY) identity:Pick<MixedPrivateMarker,'operationId'|'scopeDigest'|'nodeUuid'>){
  this.session=new MixedPrivateSession(new MixedPrivateOperationFiles(),xray,identity);
 }
 @HttpCode(200)
 @Post('mixed-xray')
 async apply(@Req() req:Request,@Body() body:unknown,@Headers('x-rwx-mixed-mac') signature:unknown){
  try{return await this.session.dispatch(req.socket as TLSSocket,body,signature);}catch{throw new UnauthorizedException('Private recovery unavailable');}
 }
}
