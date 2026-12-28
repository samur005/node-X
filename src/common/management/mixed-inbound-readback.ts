import type { XtlsApi } from '@remnawave/xtls-sdk';
import { Account } from '@remnawave/xtls-sdk/build/src/xray-protos/proxy/hysteria/account/config';

import type { MixedInboundIdentity } from './mixed-inbound-identity';
import { verifyDecodedUsers } from './plain-vless-recovery';

function refuse(): never { throw new Error('MIXED_INBOUND_READBACK_REFUSED'); }
const ID = /^[1-9][0-9]{0,18}$/;

// SDK 0.17.0's generic DecodedUser parser rejects Hysteria Account even
// though its generated xray-proto codec recognizes it. Use the actual raw
// HandlerService client, require exact canonical generated account bytes,
// never downgrade to a mere username or count test.
export function decodeHysteriaAccount(raw: unknown) {
    if (!raw || typeof raw !== 'object') return refuse();
    const user = raw as { level?: unknown; email?: unknown; account?: { type?: unknown; value?: unknown } };
    if (user.level !== 0 || typeof user.email !== 'string' || !ID.test(user.email)) return refuse();
    const account = user.account;
    if (!account || account.type !== Account.$type || !(account.value instanceof Uint8Array) ||
        account.value.length < 1 || account.value.length > 4096) return refuse();
    let decoded: Account;
    try { decoded = Account.decode(account.value); } catch { return refuse(); }
    if (typeof decoded.auth !== 'string' || decoded.auth.length < 1 || Buffer.byteLength(decoded.auth) > 1024) return refuse();
    if (!Buffer.from(Account.encode(decoded).finish()).equals(Buffer.from(account.value))) return refuse();
    return { username: user.email, auth: decoded.auth, level: 0 as const, protocol: 'hysteria' as const };
}

export async function verifyMixedInboundIdentity(sdk: XtlsApi, expected: MixedInboundIdentity[]): Promise<void> {
    for (const inbound of expected) {
        if (inbound.protocol === 'vless') {
            const result = await sdk.handler.getInboundUsers(inbound.tag);
            if (!result.isOk || !result.data) return refuse();
            verifyDecodedUsers({ tag: inbound.tag, users: inbound.users.map(({ username, id, flow, level }) =>
                ({ username, id, flow, level })) }, result.data.users);
            continue;
        }
        const byName = new Map(inbound.users.map((user) => [user.username, user.auth]));
        if (byName.size !== inbound.users.length) return refuse();
        const result = await sdk.handler.rawClient.getInboundUsers({ tag: inbound.tag });
        if (!result || !Array.isArray(result.users) || result.users.length !== byName.size) return refuse();
        for (const raw of result.users) {
            const account = decodeHysteriaAccount(raw);
            if (!byName.has(account.username) || byName.get(account.username) !== account.auth) return refuse();
            byName.delete(account.username);
        }
        if (byName.size) return refuse();
    }
}
