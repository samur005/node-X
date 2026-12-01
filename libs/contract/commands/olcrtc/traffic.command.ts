/**
 * olcRTC per-key traffic from the sidecar's loopback GET /stats. Counters are
 * cumulative since the olcrtc process started (a restart resets them; a
 * SIGHUP key reload does not). As with AWG, the panel keeps the previous value
 * per (key, node) and adds only the difference.
 *
 * rxBytes = received from the client (olcrtc "up"), txBytes = sent to the
 * client (olcrtc "down").
 *
 * Combined Remnawave X work is AGPL-3.0-only.
 */
import { z } from 'zod';

import { REST_API } from '../../api';

export const OlcrtcTrafficEntrySchema = z.object({
    id: z.string(),
    keyId: z.string(),
    rxBytes: z.number().int().nonnegative(),
    txBytes: z.number().int().nonnegative(),
});

export namespace GetOlcrtcTrafficCommand {
    export const url = REST_API.OLCRTC.TRAFFIC;

    export const ResponseSchema = z.object({
        response: z.object({
            peers: z.array(OlcrtcTrafficEntrySchema),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
