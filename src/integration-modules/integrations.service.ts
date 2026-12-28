import type { CombinedPorts } from '@common/management/combined-runtime-executor';
import { TrackedMutation,targetMutationAdmission,type RecoveryLease } from '@common/management/target-mutation-admission';

import { Inject, Injectable, Logger } from '@nestjs/common';

import { TNodeMetadata } from '@libs/contracts/models';

import {
    INodeIntegration,
    INodeIntegrationResult,
    NODE_INTEGRATIONS,
} from './integrations.contract';

@Injectable()
export class IntegrationsService {
    private readonly logger = new Logger(IntegrationsService.name);

    constructor(@Inject(NODE_INTEGRATIONS) private readonly integrations: INodeIntegration[]) {
        if (this.integrations.length > 0) {
            this.logger.log(
                `Enabled integration(s): ${this.integrations.map((i) => i.name).join(', ')}.`,
            );
        }
    }

    @TrackedMutation('async', true)
    public async sync(
        integrationConfig: unknown | undefined,
        nodeMetadata: TNodeMetadata | undefined,
    ): Promise<INodeIntegrationResult> {
        if (this.integrations.length === 0) return { error: null };
        if (!nodeMetadata) return { error: 'Node metadata is missing.' };

        const errors: string[] = [];

        for (const integration of this.integrations) {
            try {
                const { error } = await integration.sync({
                    integrationConfig: this.asRecord(integrationConfig),
                    nodeMetadata,
                });

                if (error) errors.push(`[${integration.name}] ${error}`);
            } catch (error) {
                const message = error instanceof Error ? error.message : 'Unknown error';

                this.logger.error(`Integration "${integration.name}" threw: ${message}`);

                errors.push(`[${integration.name}] ${message}`);
            }
        }

        return { error: errors.length > 0 ? errors.join('; ') : null };
    }

    @TrackedMutation('async', true)
    public async stop(): Promise<void> {
        for (const integration of this.integrations) {
            try {
                await integration.stop();
            } catch (error) {
                this.logger.warn(`Failed to stop integration "${integration.name}": ${error}`);
            }
        }
    }

    public qualifiedCombinedPorts(lease:RecoveryLease):CombinedPorts{
        targetMutationAdmission.assertCombinedRecovery(lease);const q=this.integrations.filter(x=>x.name==='qwdtt'),m=this.integrations.filter(x=>x.name==='mieru');
        if(q.length!==1||m.length!==1||!q[0].combinedPort||!m[0].combinedPort)throw Error('COMBINED_PORTS_UNAVAILABLE');
        return {qwdtt:q[0].combinedPort(),mieru:m[0].combinedPort()} as CombinedPorts;
    }

    private asRecord(value: unknown): Record<string, unknown> {
        return typeof value === 'object' && value !== null && !Array.isArray(value)
            ? (value as Record<string, unknown>)
            : {};
    }
}
