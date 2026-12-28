import { TrackedMutation } from '@common/management/target-mutation-admission';

import { Injectable } from '@nestjs/common';

import { SyncSingboxCommand } from '@libs/contracts/commands';

import { SingboxSupervisorService } from '@integration-modules/singbox/singbox.supervisor';
import { sanitizeSingboxSyncRequest } from '@integration-modules/singbox/singbox.types';

@Injectable()
export class SingboxService {
    constructor(private readonly supervisor: SingboxSupervisorService) {}

    @TrackedMutation('async', true)
    public async sync(body: SyncSingboxCommand.Request) {
        const { error } = await this.supervisor.reconcile(sanitizeSingboxSyncRequest(body));
        const status = this.supervisor.status();
        return {
            error,
            running: status.running,
            pid: status.pid,
        };
    }

    public async status() {
        return this.supervisor.status();
    }

    public async traffic() {
        return {
            statsSupported: this.supervisor.statsSupported(),
            users: await this.supervisor.userTraffic(),
        };
    }
}
