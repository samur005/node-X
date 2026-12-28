import { TrackedMutation } from '@common/management/target-mutation-admission';

import type { ISingboxSidecarConfig } from './singbox.types';

import { Injectable, Logger, Module } from '@nestjs/common';

import type {
    INodeIntegration,
    INodeIntegrationDescriptor,
    INodeIntegrationResult,
    INodeIntegrationStartOptions,
} from '../integrations.contract';
import { SingboxSupervisorService } from './singbox.supervisor';
import { SINGBOX_INTEGRATION_KEY, sanitizeSingboxSyncRequest } from './singbox.types';

export { SINGBOX_INTEGRATION_KEY };

@Injectable()
export class SingboxIntegrationService implements INodeIntegration {
    public readonly name = SINGBOX_INTEGRATION_KEY;
    private readonly logger = new Logger(SingboxIntegrationService.name);

    constructor(private readonly supervisor: SingboxSupervisorService) {}

    @TrackedMutation('async', true)
    public async sync(options: INodeIntegrationStartOptions): Promise<INodeIntegrationResult> {
        const payload = this.readPayload(options.integrationConfig);
        if (!payload) {
            await this.supervisor.reconcile({ enabled: false, anytls: null, naive: null });
            return { error: null };
        }

        const { error } = await this.supervisor.reconcile(payload);
        if (error) {
            this.logger.error(`sing-box sync failed: ${error}`);
        }
        return { error };
    }

    @TrackedMutation('async', true)
    public async stop(): Promise<void> {
        await this.supervisor.reconcile({ enabled: false, anytls: null, naive: null });
    }

    private readPayload(config: Record<string, unknown>): ISingboxSidecarConfig | null {
        const raw = config[SINGBOX_INTEGRATION_KEY];
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
            return null;
        }
        return sanitizeSingboxSyncRequest(raw);
    }
}

@Module({
    providers: [SingboxSupervisorService, SingboxIntegrationService],
    exports: [SingboxSupervisorService, SingboxIntegrationService],
})
export class SingboxIntegrationModule {}

export const descriptor: INodeIntegrationDescriptor = {
    module: SingboxIntegrationModule,
    service: SingboxIntegrationService,
    isAvailable: () => true,
};
