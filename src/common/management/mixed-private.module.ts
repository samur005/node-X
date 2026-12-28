import { Module,DynamicModule } from '@nestjs/common';
import { XrayModule } from '@modules/xray-core/xray.module';
import { MixedPrivateController,MIXED_BOOT_IDENTITY } from './mixed-private.controller';
import type { MixedPrivateMarker } from './plain-private-operation';
@Module({})
export class MixedPrivateModule {
 static forManagedBoot(marker:MixedPrivateMarker):DynamicModule{
  return {module:MixedPrivateModule,imports:[XrayModule],controllers:[MixedPrivateController],
   providers:[{provide:MIXED_BOOT_IDENTITY,useValue:Object.freeze({operationId:marker.operationId,scopeDigest:marker.scopeDigest,nodeUuid:marker.nodeUuid})}]};
 }
}
