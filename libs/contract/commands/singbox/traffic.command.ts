/**
 * AnyTLS and naive per-user traffic from the official sing-box V2Ray API
 * stats (build tag with_v2ray_api). Counters are cumulative since the node
 * process started: sing-box restarts (config changes) do not reset them, a
 * node restart does. As with qWDTT, AWG and olcRTC, the panel keeps the
 * previous value per (user, node, protocol) and adds only the difference.
 *
 * upBytes = from the client (sing-box "uplink"), downBytes = to the client
 * ("downlink"). name is the AnyTLS user name or the naive username exactly
 * as the panel sent it. statsSupported = false when the sing-box binary was
 * built without with_v2ray_api (no counters at all).
 *
 * Combined Remnawave X work is AGPL-3.0-only.
 */
import { z } from 'zod';

import { REST_API } from '../../api';

export const SingboxTrafficEntrySchema = z.object({
    protocol: z.enum(['anytls', 'naive']),
    name: z.string(),
    upBytes: z.number().int().nonnegative(),
    downBytes: z.number().int().nonnegative(),
});

export namespace GetSingboxTrafficCommand {
    export const url = REST_API.SINGBOX.TRAFFIC;

    export const ResponseSchema = z.object({
        response: z.object({
            statsSupported: z.boolean(),
            users: z.array(SingboxTrafficEntrySchema),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
