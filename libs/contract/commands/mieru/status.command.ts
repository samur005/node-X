import { z } from 'zod';

import { REST_API } from '../../api';

export namespace GetMieruStatusCommand {
    export const url = REST_API.MIERU.STATUS;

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
            listenPort: z.number().int(),
            transport: z.enum(['TCP', 'UDP']),
            users: z.number().int(),
            error: z.string().optional(),
            lastExit: z.string().optional(),
            logs: z.array(z.string()),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
