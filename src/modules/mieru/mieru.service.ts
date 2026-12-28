import { TrackedMutation } from '@common/management/target-mutation-admission';

import { Injectable } from '@nestjs/common';

import { SyncMieruCommand } from '@libs/contracts/commands';

import { MieruSupervisorService } from '@integration-modules/mieru/mieru.supervisor';
import { sanitizeMieruSyncRequest } from '@integration-modules/mieru/mieru.types';

@Injectable()
export class MieruService {
    constructor(private readonly supervisor: MieruSupervisorService) {}

    @TrackedMutation('async', true)
    public async sync(body: SyncMieruCommand.Request) {
        const { error } = await this.supervisor.reconcile(sanitizeMieruSyncRequest(body));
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
        return { users: await this.supervisor.userTraffic() };
    }
}
