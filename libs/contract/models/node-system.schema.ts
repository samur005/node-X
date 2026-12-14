import { z } from 'zod';

export const NetworkInterfaceSchema = z.object({
    interface: z.string(),
    rxBytesPerSec: z.number(),
    txBytesPerSec: z.number(),
    rxTotal: z.number(),
    txTotal: z.number(),
});

export const NodeSystemInfoSchema = z.object({
    arch: z.string(),
    cpus: z.int(),
    cpuModel: z.string(),
    memoryTotal: z.number(),
    hostname: z.string(),
    platform: z.string(),
    release: z.string(),
    type: z.string(),
    version: z.string(),
    networkInterfaces: z.array(z.string()),
});

const ResourceUsageSchema = z
    .object({ total: z.number().int().nonnegative(), used: z.number().int().nonnegative() })
    .refine(({ used, total }) => used <= total);

const NodeResourcesSchema = z.object({
    cpuSpeedMHz: z.number().int().positive().optional().catch(undefined),
    ram: ResourceUsageSchema.optional().catch(undefined),
    disk: ResourceUsageSchema.optional().catch(undefined),
    swap: ResourceUsageSchema.optional().catch(undefined),
    osName: z.string().max(100).optional().catch(undefined),
});

export const NodeSystemStatsSchema = z.object({
    memoryFree: z.number(),
    memoryUsed: z.number(),
    uptime: z.number(),
    loadAvg: z.array(z.number()),
    interface: z.nullable(NetworkInterfaceSchema),
    resources: NodeResourcesSchema.optional().catch(undefined),
});

export type TNodeSystemStats = z.infer<typeof NodeSystemStatsSchema>;

export const NodeSystemSchema = z.object({
    info: NodeSystemInfoSchema,
    stats: NodeSystemStatsSchema,
});

export type TNetworkInterface = z.infer<typeof NetworkInterfaceSchema>;
export type TNodeSystemInfo = z.infer<typeof NodeSystemInfoSchema>;
export type TNodeSystem = z.infer<typeof NodeSystemSchema>;
