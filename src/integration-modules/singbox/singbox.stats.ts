/**
 * Per-user traffic from the official sing-box V2Ray API StatsService
 * (experimental.v2ray_api, build tag with_v2ray_api). sing-box names the
 * counters "user>>>NAME>>>traffic>>>uplink|downlink" (uplink = from the
 * client, downlink = to the client) for every user listed in
 * experimental.v2ray_api.stats.users; they live in memory and restart at
 * zero with the process.
 *
 * The two messages we need are encoded by hand (protobuf wire format of
 * experimental/v2rayapi/stats.proto) instead of vendoring generated code.
 * Combined Remnawave X work is AGPL-3.0-only.
 */

import { ChannelCredentials, createChannel, createClient } from 'nice-grpc';

import { ANYTLS_STATS_USER_PREFIX } from './singbox.config';

export const SINGBOX_STATS_SERVICE = 'v2ray.core.app.stats.command.StatsService';
export const DEFAULT_SINGBOX_STATS_LISTEN = '127.0.0.1:56113';
export const ENV_SINGBOX_STATS_LISTEN = 'SINGBOX_STATS_LISTEN';
const QUERY_TIMEOUT_MS = 5_000;

export interface ISingboxStat {
    name: string;
    value: number;
}

export type TSingboxTrafficProtocol = 'anytls' | 'naive';

export interface ISingboxUserCounter {
    protocol: TSingboxTrafficProtocol;
    name: string;
    upBytes: number;
    downBytes: number;
}

export function singboxStatsListen(): string {
    const fromEnv = process.env[ENV_SINGBOX_STATS_LISTEN]?.trim();
    return fromEnv && /^127\.0\.0\.1:\d{1,5}$/.test(fromEnv)
        ? fromEnv
        : DEFAULT_SINGBOX_STATS_LISTEN;
}

/** `sing-box version` prints "Tags: a,b,c"; the stats API needs with_v2ray_api. */
export function singboxHasV2rayApi(versionOutput: string): boolean {
    const match = versionOutput.match(/^Tags:\s*(.+)$/m);
    if (!match) {
        return false;
    }
    return match[1]
        .split(',')
        .map((tag) => tag.trim())
        .includes('with_v2ray_api');
}

/** QueryStatsRequest with no patterns (all counters) and reset = false: empty message. */
export function encodeQueryStatsRequest(): Buffer {
    return Buffer.alloc(0);
}

export function decodeQueryStatsResponse(buf: Uint8Array): ISingboxStat[] {
    const out: ISingboxStat[] = [];
    const reader = new ProtoReader(buf);
    while (!reader.done()) {
        const { field, wire } = reader.tag();
        if (field === 1 && wire === 2) {
            out.push(decodeStat(reader.bytes()));
        } else {
            reader.skip(wire);
        }
    }
    return out;
}

function decodeStat(buf: Uint8Array): ISingboxStat {
    const reader = new ProtoReader(buf);
    let name = '';
    let value = 0;
    while (!reader.done()) {
        const { field, wire } = reader.tag();
        if (field === 1 && wire === 2) {
            name = new TextDecoder().decode(reader.bytes());
        } else if (field === 2 && wire === 0) {
            value = Number(BigInt.asIntN(64, reader.varint()));
        } else {
            reader.skip(wire);
        }
    }
    return { name, value };
}

/**
 * Group "user>>>NAME>>>traffic>>>uplink|downlink" counters per user. AnyTLS
 * users are written to sing-box as "anytls:NAME" (their name is not part of
 * AnyTLS auth), naive users keep their username (it is the basic-auth
 * login), so one panel user on both inbounds gets two separate counters.
 * A naive username cannot contain ":" (HTTP basic auth), so the prefix is
 * unambiguous.
 */
export function singboxUserCounters(stats: ISingboxStat[]): ISingboxUserCounter[] {
    const byKey = new Map<string, ISingboxUserCounter>();
    for (const stat of stats) {
        if (!stat.name.startsWith('user>>>')) {
            continue;
        }
        const rest = stat.name.slice('user>>>'.length);
        let direction: 'up' | 'down';
        let user: string;
        if (rest.endsWith('>>>traffic>>>uplink')) {
            direction = 'up';
            user = rest.slice(0, -'>>>traffic>>>uplink'.length);
        } else if (rest.endsWith('>>>traffic>>>downlink')) {
            direction = 'down';
            user = rest.slice(0, -'>>>traffic>>>downlink'.length);
        } else {
            continue;
        }
        if (!user) {
            continue;
        }
        let protocol: TSingboxTrafficProtocol = 'naive';
        let name = user;
        if (user.startsWith(ANYTLS_STATS_USER_PREFIX)) {
            protocol = 'anytls';
            name = user.slice(ANYTLS_STATS_USER_PREFIX.length);
            if (!name) {
                continue;
            }
        }
        const key = `${protocol}\u0000${name}`;
        const entry = byKey.get(key) ?? { protocol, name, upBytes: 0, downBytes: 0 };
        const value = Number.isFinite(stat.value) && stat.value > 0 ? stat.value : 0;
        if (direction === 'up') {
            entry.upBytes = value;
        } else {
            entry.downBytes = value;
        }
        byKey.set(key, entry);
    }
    return [...byKey.values()].sort((a, b) =>
        a.protocol === b.protocol
            ? a.name.localeCompare(b.name)
            : a.protocol.localeCompare(b.protocol),
    );
}

const StatsServiceDefinition = {
    queryStats: {
        path: `/${SINGBOX_STATS_SERVICE}/QueryStats`,
        requestStream: false,
        responseStream: false,
        requestSerialize: (value: Buffer) => value,
        requestDeserialize: (value: Buffer) => value,
        responseSerialize: (value: ISingboxStat[]) => Buffer.from(encodeStatsForTests(value)),
        responseDeserialize: (value: Buffer) => decodeQueryStatsResponse(new Uint8Array(value)),
    },
} as const;

/** One QueryStats call against the local sing-box (all counters, no reset). */
export async function querySingboxStats(listen: string): Promise<ISingboxStat[]> {
    const channel = createChannel(listen, ChannelCredentials.createInsecure());
    try {
        const client = createClient(StatsServiceDefinition, channel);
        return await client.queryStats(encodeQueryStatsRequest(), {
            signal: AbortSignal.timeout(QUERY_TIMEOUT_MS),
        });
    } finally {
        channel.close();
    }
}

/** Encode a QueryStatsResponse (tests and the response serializer only). */
export function encodeStatsForTests(stats: ISingboxStat[]): Uint8Array {
    const parts: number[] = [];
    for (const stat of stats) {
        const name = Array.from(new TextEncoder().encode(stat.name));
        const inner = [
            0x0a,
            ...varint(BigInt(name.length)),
            ...name,
            0x10,
            ...varint(BigInt.asUintN(64, BigInt(stat.value))),
        ];
        parts.push(0x0a, ...varint(BigInt(inner.length)), ...inner);
    }
    return new Uint8Array(parts);
}

function varint(value: bigint): number[] {
    const out: number[] = [];
    let v = value;
    do {
        let byte = Number(v & 0x7fn);
        v >>= 7n;
        if (v > 0n) {
            byte |= 0x80;
        }
        out.push(byte);
    } while (v > 0n);
    return out;
}

class ProtoReader {
    private pos = 0;

    constructor(private readonly buf: Uint8Array) {}

    public done(): boolean {
        return this.pos >= this.buf.length;
    }

    public tag(): { field: number; wire: number } {
        const value = Number(this.varint());
        return { field: value >>> 3, wire: value & 0x7 };
    }

    public varint(): bigint {
        let result = 0n;
        let shift = 0n;
        for (;;) {
            if (this.pos >= this.buf.length) {
                throw new Error('protobuf: truncated varint');
            }
            const byte = this.buf[this.pos++];
            result |= BigInt(byte & 0x7f) << shift;
            if ((byte & 0x80) === 0) {
                return result;
            }
            shift += 7n;
            if (shift > 63n) {
                throw new Error('protobuf: varint too long');
            }
        }
    }

    public bytes(): Uint8Array {
        const length = Number(this.varint());
        if (this.pos + length > this.buf.length) {
            throw new Error('protobuf: truncated field');
        }
        const out = this.buf.subarray(this.pos, this.pos + length);
        this.pos += length;
        return out;
    }

    public skip(wire: number): void {
        if (wire === 0) {
            this.varint();
        } else if (wire === 1) {
            this.pos += 8;
        } else if (wire === 2) {
            this.bytes();
        } else if (wire === 5) {
            this.pos += 4;
        } else {
            throw new Error(`protobuf: unsupported wire type ${wire}`);
        }
    }
}
