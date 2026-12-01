/**
 * olcRTC node sync contract. The node renders olcrtc's `mode: srv` YAML and
 * crypto.keys_file from this payload, restarts the sidecar when the room /
 * provider / transport change and sends SIGHUP when only the keys change.
 *
 * Combined Remnawave X work is AGPL-3.0-only. Field meanings follow
 * ghostlane-project/olcrtc v0.15.1 docs/settings.md (Apache-2.0).
 *
 * Every key is a per-user 64-hex secret; the node never logs it and reports
 * traffic by the panel `id` plus olcrtc's key id (hex(sha256(key))[:16]).
 */
import { z } from 'zod';

import { REST_API } from '../../api';

export const OlcrtcProviderSchema = z.enum([
    'jitsi',
    'telemost',
    'wbstream',
    'salutejazz',
    'vkcalls',
    'mtslink',
    'max',
]);

export const OlcrtcTransportSchema = z.enum([
    'datachannel',
    'vp8channel',
    'seichannel',
    'videochannel',
]);

export const OlcrtcInstanceSchema = z.object({
    provider: OlcrtcProviderSchema,
    /** Defaults per provider: jitsi/salutejazz/max → datachannel, others → vp8channel. */
    transport: OlcrtcTransportSchema.optional(),
    /** room.id; empty + autoGenerateRoom → the node creates (and caches) one. */
    roomId: z.string().optional(),
    autoGenerateRoom: z.boolean().optional(),
    jitsiInstance: z.string().optional(),
    /** VK organizer user token, only for creating a vkcalls room. Never persisted. */
    organizerToken: z.string().optional(),
    /** auth.token (wbstream account token, max calls token). */
    authToken: z.string().optional(),
    dns: z.string().optional(),
    maxSessionDuration: z.string().optional(),
    dtlsProfile: z.string().optional(),
    statsPort: z.number().int().min(1).max(65535).optional(),
    socksProxy: z
        .object({
            addr: z.string().min(1),
            port: z.number().int().min(1).max(65535),
            user: z.string().optional(),
            pass: z.string().optional(),
        })
        .nullable()
        .optional(),
    vp8: z
        .object({ fps: z.number().int().optional(), batchSize: z.number().int().optional() })
        .optional(),
    sei: z
        .object({
            fps: z.number().int().optional(),
            batchSize: z.number().int().optional(),
            fragmentSize: z.number().int().optional(),
            ackTimeoutMs: z.number().int().optional(),
        })
        .optional(),
    video: z
        .object({
            width: z.number().int().optional(),
            height: z.number().int().optional(),
            fps: z.number().int().optional(),
            codec: z.enum(['qrcode', 'tile']).optional(),
            qrSize: z.number().int().optional(),
            qrRecovery: z.enum(['low', 'medium', 'high', 'highest']).optional(),
            tileModule: z.number().int().optional(),
            tileRs: z.number().int().optional(),
        })
        .optional(),
    debug: z.boolean().optional(),
});

export const OlcrtcKeyEntrySchema = z.object({
    id: z.string().min(1),
    key: z.string().regex(/^[0-9a-fA-F]{64}$/),
    enabled: z.boolean().optional(),
});

export const OlcrtcSyncPayloadSchema = z.object({
    enabled: z.boolean(),
    instance: OlcrtcInstanceSchema.nullable(),
    keys: z.array(OlcrtcKeyEntrySchema),
});

export namespace SyncOlcrtcCommand {
    export const url = REST_API.OLCRTC.SYNC;

    export const RequestSchema = OlcrtcSyncPayloadSchema;

    export type Request = z.infer<typeof RequestSchema>;

    export const ResponseSchema = z.object({
        response: z.object({
            error: z.string().nullable(),
            running: z.boolean(),
            provider: OlcrtcProviderSchema.nullable(),
            transport: OlcrtcTransportSchema.nullable(),
            /** Effective room.id — persist it on the panel when roomGenerated is true. */
            roomId: z.string().nullable(),
            roomGenerated: z.boolean(),
            keys: z.number().int(),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
