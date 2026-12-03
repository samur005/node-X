import { Injectable, Logger, Module } from '@nestjs/common';

import {
    INodeIntegration,
    INodeIntegrationDescriptor,
    INodeIntegrationResult,
    INodeIntegrationStartOptions,
} from '../integrations.contract';
import { MieruSupervisorService } from './mieru.supervisor';
import {
    disabledMieruConfig,
    MIERU_INTEGRATION_KEY,
    sanitizeMieruSyncRequest,
} from './mieru.types';

export { MIERU_INTEGRATION_KEY };

@Injectable()
export class MieruIntegrationService implements INodeIntegration {
    public readonly name = MIERU_INTEGRATION_KEY;
    private readonly logger = new Logger(MieruIntegrationService.name);

    constructor(private readonly supervisor: MieruSupervisorService) {}

    public async sync(options: INodeIntegrationStartOptions): Promise<INodeIntegrationResult> {
        const raw = options.integrationConfig[MIERU_INTEGRATION_KEY];
        const config = sanitizeMieruSyncRequest(raw);
        const { error } = await this.supervisor.reconcile(config);
        if (error) {
            this.logger.error(`mieru sync failed: ${error}`);
        }
        return { error };
    }

    public async stop(): Promise<void> {
        await this.supervisor.reconcile(disabledMieruConfig());
    }
}

@Module({
    providers: [MieruSupervisorService, MieruIntegrationService],
    exports: [MieruSupervisorService, MieruIntegrationService],
})
export class MieruIntegrationModule {}

export const descriptor: INodeIntegrationDescriptor = {
    module: MieruIntegrationModule,
    service: MieruIntegrationService,
    isAvailable: () => true,
};
