# olcRTC sidecar (Remnawave X)

Runs the unmodified upstream [`ghostlane-project/olcrtc`](https://github.com/ghostlane-project/olcrtc)
binary (Apache-2.0, pinned to `v0.15.1` in `docker/Dockerfile`) as a `mode: srv`
server that tunnels over a WebRTC call room. The node glue here is original
AGPL-3.0 code; nothing is taken from other panels.

State lives in `/var/lib/remnawave/olcrtc` (`0700`):

| file          | what                                                                            |
| ------------- | ------------------------------------------------------------------------------- |
| `server.yaml` | rendered `mode: srv` config (rewritten on every sync)                           |
| `keys.txt`    | `crypto.keys_file` — one 64-hex per-user key per line (`0600`)                  |
| `room.json`   | the room the node generated itself, reused by later syncs for the same provider |

- Room / provider / transport / tuning change → the sidecar restarts.
- Only the key set changes → `SIGHUP` (olcrtc reloads `crypto.keys_file` in place
  and drops peers whose key left).
- No enabled keys → the sidecar is stopped (olcrtc refuses an empty keys file).
- Per-key traffic comes from olcrtc's loopback `GET /stats` (`127.0.0.1:18970`
  by default); olcrtc names keys by `hex(sha256(key))[:16]` and the node maps
  them back to the panel ids.

Room auto-generation (`POST /node/olcrtc/generate-room`, or `autoGenerateRoom`
on sync with an empty `roomId`):

| provider     | how                                                                                                                                                                              |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `jitsi`      | random `https://<instance>/rx<24 chars>` on a live host: `jitsiInstance` if its config.js answers, else the first healthy host of the built-in pool (default `meet.mamba.group`) |
| `salutejazz` | upstream `mode: gen` (`gen.amount: 1`) → `<code>:<password>`                                                                                                                     |
| `vkcalls`    | VK `calls.start` with the organizer's user token (`organizerToken`, never stored) → join link                                                                                    |
| others       | not possible upstream — create the room in the service and pass `roomId`                                                                                                         |
