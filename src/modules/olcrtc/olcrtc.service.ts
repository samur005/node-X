import { TrackedMutation } from '@common/management/target-mutation-admission';

import { Injectable } from '@nestjs/common';

import { GenerateOlcrtcRoomCommand, SyncOlcrtcCommand } from '@libs/contracts/commands';

import { OlcrtcSupervisorService } from '@integration-modules/olcrtc/olcrtc.supervisor';
import { sanitizeOlcrtcSyncRequest } from '@integration-modules/olcrtc/olcrtc.types';

@Injectable()
export class OlcrtcService {
    constructor(private readonly supervisor: OlcrtcSupervisorService) {}

    @TrackedMutation('async', true)
    public async sync(body: SyncOlcrtcCommand.Request) {
        return this.supervisor.reconcile(sanitizeOlcrtcSyncRequest(body));
    }

    @TrackedMutation('async', true)
    public async generateRoom(body: GenerateOlcrtcRoomCommand.Request) {
        return this.supervisor.generateRoom({
            provider: body.provider,
            jitsiInstance: body.jitsiInstance,
            organizerToken: body.organizerToken,
            dns: body.dns,
        });
    }

    public async traffic() {
        return { peers: await this.supervisor.traffic() };
    }

    public async status() {
        return this.supervisor.status();
    }
}
