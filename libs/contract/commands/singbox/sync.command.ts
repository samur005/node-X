import { z } from 'zod';

import { REST_API } from '../../api';

export const SingboxAnytlsUserSchema = z.object({
    name: z.string().min(1),
    password: z.string().min(1),
});

export const SingboxAnytlsTlsSchema = z.object({
    enabled: z.literal(true),
    serverName: z.string().optional(),
    alpn: z.array(z.string()).optional(),
    certificate: z.string().optional(),
    key: z.string().optional(),
    certificatePath: z.string().optional(),
    keyPath: z.string().optional(),
});

export const SingboxAnytlsInboundSchema = z.object({
    listen: z.string(),
    listenPort: z.number().int(),
    users: z.array(SingboxAnytlsUserSchema),
    paddingScheme: z.array(z.string()).optional(),
    tls: SingboxAnytlsTlsSchema,
});

export const SingboxSyncPayloadSchema = z.object({
    enabled: z.boolean(),
    anytls: SingboxAnytlsInboundSchema.nullable(),
});

export namespace SyncSingboxCommand {
    export const url = REST_API.SINGBOX.SYNC;

    export const RequestSchema = SingboxSyncPayloadSchema;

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
