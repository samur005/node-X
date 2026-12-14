import { Module } from '@nestjs/common';

import { SingboxIntegrationModule } from '@integration-modules/singbox/singbox.integration';

import { SingboxController } from './singbox.controller';
import { SingboxService } from './singbox.service';

@Module({
    imports: [SingboxIntegrationModule],
    controllers: [SingboxController],
    providers: [SingboxService],
})
export class SingboxModule {}
