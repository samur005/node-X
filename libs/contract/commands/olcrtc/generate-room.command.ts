/**
 * olcRTC room generation. jitsi → random room on the chosen (or default)
 * instance; salutejazz → upstream `mode: gen`; vkcalls → VK calls.start with
 * the organizer's user token. Other providers return an error.
 *
 * Combined Remnawave X work is AGPL-3.0-only.
 */
import { z } from 'zod';

import { REST_API } from '../../api';
import { OlcrtcProviderSchema } from './sync.command';

export namespace GenerateOlcrtcRoomCommand {
    export const url = REST_API.OLCRTC.GENERATE_ROOM;

    export const RequestSchema = z.object({
        provider: OlcrtcProviderSchema,
        jitsiInstance: z.string().optional(),
        organizerToken: z.string().optional(),
        dns: z.string().optional(),
    });

    export type Request = z.infer<typeof RequestSchema>;

    export const ResponseSchema = z.object({
        response: z.object({
            provider: OlcrtcProviderSchema,
            roomId: z.string().nullable(),
            error: z.string().nullable(),
        }),
    });

    export type Response = z.infer<typeof ResponseSchema>;
}
