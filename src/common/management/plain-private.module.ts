import { Module,DynamicModule } from '@nestjs/common';
import { XrayModule } from '@modules/xray-core/xray.module';
import { PlainPrivateController,PLAIN_BOOT_IDENTITY } from './plain-private.controller';
import type { PrivateMarker } from './plain-private-operation';
@Module({})
export class PlainPrivateModule {
 static forManagedBoot(marker:PrivateMarker):DynamicModule{
  return {module:PlainPrivateModule,imports:[XrayModule],controllers:[PlainPrivateController],
   providers:[{provide:PLAIN_BOOT_IDENTITY,useValue:Object.freeze({operationId:marker.operationId,scopeDigest:marker.scopeDigest,nodeUuid:marker.nodeUuid})}]};
 }
}
