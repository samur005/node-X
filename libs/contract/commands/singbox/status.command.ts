import { z } from 'zod';

import { REST_API } from '../../api';

export namespace GetSingboxStatusCommand {
    export const url = REST_API.SINGBOX.STATUS;

    export const ResponseSchema = z.object({
        response: z.object({
            supported: z.boolean(),
            enabled: z.boolean(),
            running: z.boolean(),
            pid: z.number().int(),
            uptime: z.number().int(),
            binary: z.string(),
            binaryFound: z.boolean(),
            version: z.string().optional(),
            egress: z.literal('direct'),
            inbounds: z.object({
                anytls: z
                    .object({
                        listenPort: z.number().int(),
                        users: z.number().int(),
                        tls: z.boolean(),
                        error: z.string().optional(),
                    })
                    .optional(),
                naive: z
                    .object({
                        listenPort: z.number().int(),
                        network: z.enum(['both', 'tcp', 'udp']),
                        users: z.number().int(),
                        tls: z.boolean(),
                        certificate: z
                            .object({
                                source: z.literal('auto'),
                                certificatePath: z.string(),
                                keyPath: z.string(),
                                domain: z.string(),
                                wildcard: z.boolean(),
                                notAfter: z.string(),
                                subject: z.string(),
                                issuer: z.string(),
                            })
                            .optional(),
                        error: z.string().optional(),
                    })
                    .optional(),
            }),
            error: z.string().optional(),
            lastExit: z.string().optional(),
            logs: z.array(z.string()),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
