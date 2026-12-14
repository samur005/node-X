export const OLCRTC_CONTROLLER = 'olcrtc' as const;

export const OLCRTC_ROUTES = {
    SYNC: 'sync', // post
    STATUS: 'status', // get
    TRAFFIC: 'traffic', // get
    GENERATE_ROOM: 'generate-room', // post
} as const;
