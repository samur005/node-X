import type { TMieruTransport } from './mieru.types';

import { createSocket } from 'node:dgram';

import { checkTcpPortFree } from '../singbox/singbox.port';

/**
 * mita keeps its daemon alive when the proxy cannot bind and only logs the
 * failure, so the port is probed here first to fail the sync clearly.
 */
export async function checkMieruPortFree(
    port: number,
    listen: string,
    transport: TMieruTransport,
): Promise<void> {
    if (transport === 'TCP') {
        await checkTcpPortFree(port, listen);
        return;
    }
    await checkUdpPortFree(port, listen);
}

export async function checkUdpPortFree(port: number, listen: string): Promise<void> {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`port ${port} is out of range`);
    }
    const value = listen.trim() || '0.0.0.0';
    const hosts = value === '0.0.0.0' || value === '::' ? ['0.0.0.0', '::'] : [value];
    for (const host of hosts) {
        await bindUdpOnce(port, host);
    }
}

function bindUdpOnce(port: number, host: string): Promise<void> {
    return new Promise((resolve, reject) => {
        const type = host.includes(':') ? 'udp6' : 'udp4';
        const socket = createSocket({ type, reuseAddr: false });
        socket.once('error', (error: NodeJS.ErrnoException) => {
            socket.close();
            if (error.code === 'EADDRINUSE') {
                reject(new Error(`UDP port ${port} is already in use`));
                return;
            }
            if (
                type === 'udp6' &&
                (error.code === 'EAFNOSUPPORT' ||
                    error.code === 'EADDRNOTAVAIL' ||
                    error.code === 'EPROTONOSUPPORT')
            ) {
                resolve();
                return;
            }
            reject(new Error(`UDP port ${port}: ${error.message}`));
        });
        socket.bind({ port, address: host, exclusive: true }, () => {
            socket.close(() => resolve());
        });
    });
}
