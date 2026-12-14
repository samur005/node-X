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
    // naive / AnyTLS: discover an existing certificate on the node (no self-signed fallback)
    auto: z.boolean().optional(),
    autoDomains: z.array(z.string()).optional(),
});

export const SingboxAnytlsInboundSchema = z.object({
    listen: z.string(),
    listenPort: z.number().int(),
    users: z.array(SingboxAnytlsUserSchema),
    paddingScheme: z.array(z.string()).optional(),
    tls: SingboxAnytlsTlsSchema,
});

export const SingboxNaiveUserSchema = z.object({
    name: z.string().min(1),
    password: z.string().min(1),
});

export const SingboxNaiveInboundSchema = z.object({
    listen: z.string(),
    listenPort: z.number().int(),
    network: z.enum(['both', 'tcp', 'udp']),
    users: z.array(SingboxNaiveUserSchema),
    quicCongestionControl: z.enum(['bbr', 'cubic', 'reno']).optional(),
    tls: SingboxAnytlsTlsSchema,
});

export const SingboxSyncPayloadSchema = z.object({
    enabled: z.boolean(),
    anytls: SingboxAnytlsInboundSchema.nullable(),
    naive: SingboxNaiveInboundSchema.nullable().optional(),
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
