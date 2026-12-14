import { readFile, statfs } from 'node:fs/promises';
import { cpus } from 'node:os';

export interface NodeResources {
    cpuSpeedMHz?: number;
    ram?: { used: number; total: number };
    disk?: { used: number; total: number };
    swap?: { used: number; total: number };
    osName?: string;
}

export function averageCpuSpeedMHz(cores: readonly { speed: number }[]): number | undefined {
    const known = cores.filter(({ speed }) => Number.isSafeInteger(speed) && speed > 0);
    if (!known.length) return undefined;
    return Math.round(known.reduce((sum, { speed }) => sum + speed, 0) / known.length);
}

type MeminfoField = 'MemTotal' | 'MemAvailable' | 'SwapTotal' | 'SwapFree';

function usage(meminfo: string, totalField: MeminfoField, freeField: MeminfoField) {
    const bytes = (field: MeminfoField) => {
        const match = meminfo.match(new RegExp(`^${field}:[ \\t]+(\\d+)[ \\t]+kB[ \\t]*$`, 'm'));
        return match ? Number(match[1]) * 1024 : NaN;
    };
    const total = bytes(totalField);
    const free = bytes(freeField);
    if (!Number.isSafeInteger(total) || !Number.isSafeInteger(free) || free > total)
        return undefined;
    return { total, used: total - free };
}

export function parseMemoryResources(meminfo: string): Pick<NodeResources, 'ram' | 'swap'> {
    return {
        ram: usage(meminfo, 'MemTotal', 'MemAvailable'),
        swap: usage(meminfo, 'SwapTotal', 'SwapFree'),
    };
}

export function filesystemUsage(info: { bsize: number; blocks: number; bfree: number }) {
    const total = info.bsize * info.blocks;
    const free = info.bsize * info.bfree;
    if (
        !Number.isSafeInteger(total) ||
        !Number.isSafeInteger(free) ||
        total <= 0 ||
        free < 0 ||
        free > total
    ) {
        return undefined;
    }
    return { total, used: total - free };
}

export function parseOsName(release: string): string | undefined {
    const name = release.match(/^PRETTY_NAME=([^\r\n]+)$/m)?.[1].trim();
    return (
        name
            ?.replace(/^(?:"(.*)"|'(.*)')$/, '$1$2')
            .trim()
            .slice(0, 100) || undefined
    );
}

async function collect(): Promise<NodeResources> {
    const [meminfo, disk, hostRelease] = await Promise.all([
        readFile('/proc/meminfo', 'utf8').catch(() => ''),
        statfs('/')
            .then(filesystemUsage)
            .catch(() => undefined),
        readFile('/run/remnawave-host/os-release', 'utf8').catch(() => ''),
    ]);

    return {
        ...parseMemoryResources(meminfo),
        cpuSpeedMHz: averageCpuSpeedMHz(cpus()),
        disk,
        osName: parseOsName(hostRelease),
    };
}

let last: { expiresAt: number; result: Promise<NodeResources | undefined> } | undefined;

export function getNodeResources(): Promise<NodeResources | undefined> {
    const now = Date.now();
    if (!last || last.expiresAt <= now) {
        last = { expiresAt: now + 15_000, result: collect().catch(() => undefined) };
    }
    return last.result;
}
