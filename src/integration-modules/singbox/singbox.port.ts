/**
 * Fail clearly when the chosen TCP port is already taken.
 * The sidecar does not pick the next port: the panel owns that choice.
 */

import { createServer } from 'node:net';

export function isAddrInUse(error: unknown): boolean {
    if (!error || typeof error !== 'object') {
        return false;
    }
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'EADDRINUSE') {
        return true;
    }
    const message = error instanceof Error ? error.message : String(error);
    return (
        message.includes('address already in use') ||
        message.includes('only one usage of each socket address')
    );
}

export async function checkTcpPortFree(port: number, listen: string): Promise<void> {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`port ${port} is out of range`);
    }
    const hosts = listenHosts(listen);
    for (const host of hosts) {
        await listenOnce(port, host);
    }
}

function listenHosts(listen: string): Array<string | undefined> {
    const value = listen.trim() || '0.0.0.0';
    if (value === '0.0.0.0' || value === '::' || value === '*') {
        // Bind on IPv4 first, then IPv6 if the host has it. A taken IPv6
        // socket is a conflict; a missing IPv6 stack is not.
        return ['0.0.0.0', '::'];
    }
    return [value];
}

function listenOnce(port: number, host: string | undefined): Promise<void> {
    return new Promise((resolve, reject) => {
        const server = createServer();
        const onError = (error: Error) => {
            server.close();
            if (isAddrInUse(error)) {
                reject(new Error(`TCP port ${port} is already in use`));
                return;
            }
            if (host === '::' && isIpv6Unavailable(error)) {
                resolve();
                return;
            }
            reject(new Error(`TCP port ${port}: ${error.message}`));
        };
        server.once('error', onError);
        server.listen({ port, host, exclusive: true }, () => {
            server.close((closeError) => {
                if (closeError) {
                    reject(closeError);
                    return;
                }
                resolve();
            });
        });
    });
}

function isIpv6Unavailable(error: unknown): boolean {
    const code = error && typeof error === 'object' ? (error as NodeJS.ErrnoException).code : '';
    return code === 'EAFNOSUPPORT' || code === 'EADDRNOTAVAIL' || code === 'EPROTONOSUPPORT';
}
