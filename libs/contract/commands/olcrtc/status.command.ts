/**
 * olcRTC node status. `link` is olcrtc's carrier state from GET /stats
 * (connecting / up / down), or unknown when the sidecar is not answering.
 *
 * Combined Remnawave X work is AGPL-3.0-only.
 */
import { z } from 'zod';

import { REST_API } from '../../api';
import { OlcrtcProviderSchema, OlcrtcTransportSchema } from './sync.command';

export namespace GetOlcrtcStatusCommand {
    export const url = REST_API.OLCRTC.STATUS;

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
            provider: OlcrtcProviderSchema.optional(),
            roomId: z.string().optional(),
            roomGenerated: z.boolean(),
            transport: OlcrtcTransportSchema.optional(),
            link: z.enum(['connecting', 'up', 'down', 'unknown']),
            keys: z.number().int(),
            egress: z.literal('direct'),
            error: z.string().optional(),
            lastExit: z.string().optional(),
            logs: z.array(z.string()),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
