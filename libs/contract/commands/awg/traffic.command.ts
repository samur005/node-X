/**
 * AWG per-peer traffic. Cumulative engine counters since the device came up;
 * they reset when the sidecar restarts or the instance is recreated. The panel
 * keeps the previous value per (peer, node) and adds only the difference.
 *
 * Combined Remnawave X work is AGPL-3.0-only.
 */
import { z } from 'zod';

import { REST_API } from '../../api';

export const AwgTrafficEntrySchema = z.object({
    publicKey: z.string(),
    rxBytes: z.number().int().nonnegative(),
    txBytes: z.number().int().nonnegative(),
    lastHandshake: z.number().int().nonnegative(),
});

export namespace GetAwgTrafficCommand {
    export const url = REST_API.AWG.TRAFFIC;

    export const ResponseSchema = z.object({
        response: z.object({
            peers: z.array(AwgTrafficEntrySchema),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
