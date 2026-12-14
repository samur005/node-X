import { Module } from '@nestjs/common';

import { OlcrtcIntegrationModule } from '@integration-modules/olcrtc/olcrtc.integration';

import { OlcrtcController } from './olcrtc.controller';
import { OlcrtcService } from './olcrtc.service';

@Module({
    imports: [OlcrtcIntegrationModule],
    controllers: [OlcrtcController],
    providers: [OlcrtcService],
})
export class OlcrtcModule {}
