import { createHash } from 'node:crypto';
import { HashedSet } from '@remnawave/hashed-set';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ID = /^[1-9][0-9]{0,18}$/;
const TAG = /^[^\x00-\x1f\x7f]{1,256}$/;
const MAX_USERS = 50_000;
const MAX_INBOUNDS = 128;

function refuse(): never { throw new Error('MIXED_INBOUND_IDENTITY_REFUSED'); }
function record(value: unknown): Record<string, unknown> {
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return refuse();
    return value as Record<string, unknown>;
}
function exact(value: Record<string, unknown>, required: string[], optional: string[] = []) {
    const keys = Object.keys(value);
    if (required.some((k) => !Object.hasOwn(value, k)) ||
        keys.some((k) => !required.includes(k) && !optional.includes(k))) refuse();
}
function valueString(value: unknown, regex: RegExp): string {
    if (typeof value !== 'string' || !regex.test(value)) return refuse();
    return value;
}
function flow(value: unknown): '' | 'xtls-rprx-vision' {
    if (value !== '' && value !== 'xtls-rprx-vision') return refuse();
    return value;
}
function stable(value: unknown): string {
    if (value === null || typeof value === 'string' || typeof value === 'boolean' ||
        (typeof value === 'number' && Number.isFinite(value))) return JSON.stringify(value);
    if (Array.isArray(value)) return '[' + value.map(stable).join(',') + ']';
    const obj = record(value);
    return '{' + Object.keys(obj).sort().map((k) => JSON.stringify(k) + ':' + stable(obj[k])).join(',') + '}';
}
export const mixedIdentityDigest = (config: unknown, hashes: unknown): string =>
    createHash('sha256').update(stable(expectedMixedIdentity(config, hashes))).digest('hex');

export interface MixedVlessUser { protocol: 'vless'; username: string; id: string; flow: '' | 'xtls-rprx-vision'; level: 0 }
export interface MixedHysteriaUser { protocol: 'hysteria'; username: string; id: string; auth: string; level: 0 }
export type MixedInboundIdentity =
    | { tag: string; protocol: 'vless'; users: MixedVlessUser[] }
    | { tag: string; protocol: 'hysteria'; users: MixedHysteriaUser[] };

// Panel and node use exactly the same identity manifest for the supported
// VLESS and Hysteria2 user tables. This is intentionally NOT proof of
// effective routing, certificate custody, sidecars, or the writer fence.
export function expectedMixedIdentity(config: unknown, inputHashes: unknown): MixedInboundIdentity[] {
    const cfg = record(config), hashes = record(inputHashes);
    exact(hashes, ['emptyConfig', 'inbounds']);
    if (!Array.isArray(cfg.inbounds) || cfg.inbounds.length < 1 ||
        cfg.inbounds.length > MAX_INBOUNDS || !Array.isArray(hashes.inbounds) ||
        typeof hashes.emptyConfig !== 'string' || hashes.emptyConfig.length < 1 ||
        hashes.emptyConfig.length > 1024) return refuse();
    const tags = new Set<string>(), result: MixedInboundIdentity[] = [];
    let total = 0;
    for (const raw of cfg.inbounds) {
        const inbound = record(raw), tag = valueString(inbound.tag, TAG);
        if (tags.has(tag) || tag.startsWith('REMNAWAVE_')) return refuse();
        tags.add(tag);
        if (inbound.protocol !== 'vless' && inbound.protocol !== 'hysteria') return refuse();
        const settings = record(inbound.settings);
        if (!Array.isArray(settings.clients) || Object.hasOwn(settings, 'users') ||
            Object.hasOwn(settings, 'testseed')) return refuse();
        const isHysteria = inbound.protocol === 'hysteria';
        if (isHysteria) {
            const stream = record(inbound.streamSettings);
            if (settings.version !== 2 || stream.network !== 'hysteria' || stream.security !== 'tls') return refuse();
        } else if (settings.decryption !== 'none') return refuse();
        const defaultFlow = isHysteria ? '' : flow(settings.flow ?? '');
        const ids = new Set<string>(), names = new Set<string>();
        const users: Array<MixedVlessUser | MixedHysteriaUser> = [];
        for (const rawUser of settings.clients) {
            if (++total > MAX_USERS) return refuse();
            const user = record(rawUser);
            if (isHysteria) exact(user, ['id', 'auth', 'email'], ['level']);
            else exact(user, ['id', 'email'], ['flow', 'level']);
            const id = valueString(user.id, UUID), username = valueString(user.email, ID);
            if (ids.has(id) || names.has(username) || (user.level ?? 0) !== 0) return refuse();
            ids.add(id); names.add(username);
            if (isHysteria) {
                if (user.auth !== id) return refuse();
                users.push({ protocol: 'hysteria', username, id, auth: id, level: 0 });
            } else {
                users.push({ protocol: 'vless', username, id, flow: flow(user.flow ?? '') || defaultFlow, level: 0 });
            }
        }
        users.sort((a,b) => a.username < b.username ? -1 : a.username > b.username ? 1 : 0);
        if (isHysteria) result.push({ tag, protocol: 'hysteria', users: users as MixedHysteriaUser[] });
        else result.push({ tag, protocol: 'vless', users: users as MixedVlessUser[] });
    }
    const seen = new Set<string>();
    for (const item of hashes.inbounds) {
        const h = record(item);
        exact(h, ['tag', 'usersCount', 'hash']);
        const tag = valueString(h.tag, TAG), inbound = result.find((r) => r.tag === tag);
        if (!inbound || !inbound.users.length || seen.has(tag) || h.usersCount !== inbound.users.length) return refuse();
        seen.add(tag);
        const set = new HashedSet(inbound.users.map((user) => user.id));
        try { if (h.hash !== set.hash64String) return refuse(); } finally { set.clear(); }
    }
    if (result.some((r) => r.users.length && !seen.has(r.tag))) return refuse();
    result.sort((a,b) => a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0);
    return result;
}
