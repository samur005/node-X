import { TrackedMutation } from '@common/management/target-mutation-admission';

import type { IOlcrtcSidecarConfig } from './olcrtc.types';

import { Injectable, Logger, Module } from '@nestjs/common';

import type {
    INodeIntegration,
    INodeIntegrationDescriptor,
    INodeIntegrationResult,
    INodeIntegrationStartOptions,
} from '../integrations.contract';
import { OlcrtcSupervisorService } from './olcrtc.supervisor';
import { sanitizeOlcrtcSyncRequest } from './olcrtc.types';

export const OLCRTC_INTEGRATION_KEY = 'olcrtc';

const DISABLED: IOlcrtcSidecarConfig = { enabled: false, instance: null, keys: [] };

@Injectable()
export class OlcrtcIntegrationService implements INodeIntegration {
    public readonly name = OLCRTC_INTEGRATION_KEY;
    private readonly logger = new Logger(OlcrtcIntegrationService.name);

    constructor(private readonly supervisor: OlcrtcSupervisorService) {}

    @TrackedMutation('async', true)
    public async sync(options: INodeIntegrationStartOptions): Promise<INodeIntegrationResult> {
        const payload = this.readPayload(options.integrationConfig);
        if (!payload) {
            await this.supervisor.reconcile(DISABLED);
            return { error: null };
        }

        const { error } = await this.supervisor.reconcile(payload);
        if (error) {
            this.logger.error(`olcRTC sync failed: ${error}`);
        }
        return { error };
    }

    @TrackedMutation('async', true)
    public async stop(): Promise<void> {
        await this.supervisor.reconcile(DISABLED);
    }

    private readPayload(config: Record<string, unknown>): IOlcrtcSidecarConfig | null {
        const raw = config[OLCRTC_INTEGRATION_KEY];
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
            return null;
        }
        return sanitizeOlcrtcSyncRequest(raw as IOlcrtcSidecarConfig);
    }
}

@Module({
    providers: [OlcrtcSupervisorService, OlcrtcIntegrationService],
    exports: [OlcrtcSupervisorService, OlcrtcIntegrationService],
})
export class OlcrtcIntegrationModule {}

export const descriptor: INodeIntegrationDescriptor = {
    module: OlcrtcIntegrationModule,
    service: OlcrtcIntegrationService,
    isAvailable: () => true,
};
