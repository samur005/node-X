/**
 * mieru per-user traffic from the official mita metrics
 * (`mita get metrics`, "users" section: UploadBytes = client to server,
 * DownloadBytes = server to client). Counters are cumulative since the node
 * process started: mita restarts (config changes) do not reset them, a node
 * restart does. As with qWDTT, AWG and olcRTC, the panel keeps the previous
 * value per (user, node) and adds only the difference.
 *
 * Combined Remnawave X work is AGPL-3.0-only.
 */
import { z } from 'zod';

import { REST_API } from '../../api';

export const MieruTrafficEntrySchema = z.object({
    name: z.string(),
    upBytes: z.number().int().nonnegative(),
    downBytes: z.number().int().nonnegative(),
});

export namespace GetMieruTrafficCommand {
    export const url = REST_API.MIERU.TRAFFIC;

    export const ResponseSchema = z.object({
        response: z.object({
            users: z.array(MieruTrafficEntrySchema),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
