import { z } from 'zod';

import { REST_API } from '../../api';

export const MieruUserSchema = z.object({
    name: z.string().min(1).max(64),
    password: z.string().min(1).max(64),
});

export const MieruTrafficPatternSchema = z.object({
    seed: z.number().int(),
    unlockAll: z.boolean().optional(),
});

/** internals.integrations.mieru and POST /node/mieru/sync share this shape. */
export const MieruSyncPayloadSchema = z.object({
    enabled: z.boolean(),
    listen: z.string(),
    listenPort: z.number().int(),
    transport: z.enum(['TCP', 'UDP']),
    users: z.array(MieruUserSchema),
    mtu: z.number().int().optional(),
    userHintIsMandatory: z.boolean().optional(),
    trafficPattern: MieruTrafficPatternSchema.optional(),
});

export namespace SyncMieruCommand {
    export const url = REST_API.MIERU.SYNC;

    export const RequestSchema = MieruSyncPayloadSchema;

    export type Request = z.infer<typeof RequestSchema>;

    export const ResponseSchema = z.object({
        response: z.object({
            error: z.string().nullable(),
            running: z.boolean(),
            pid: z.number().int(),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
