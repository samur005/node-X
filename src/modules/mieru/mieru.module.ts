import { Module } from '@nestjs/common';

import { MieruIntegrationModule } from '@integration-modules/mieru/mieru.integration';

import { MieruController } from './mieru.controller';
import { MieruService } from './mieru.service';

@Module({
    imports: [MieruIntegrationModule],
    controllers: [MieruController],
    providers: [MieruService],
})
export class MieruModule {}
