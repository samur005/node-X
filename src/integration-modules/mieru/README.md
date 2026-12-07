# Remnawave X mieru integration

This supervisor runs the **official** [mieru](https://github.com/enfein/mieru)
server binary `mita` (`/usr/local/bin/mita`, GPL-3.0) as a separate process
next to Xray. Combined Remnawave X work is AGPL-3.0-only. The binary is
installed unmodified from the upstream release; its source is not vendored.

Pinned release: **v3.40.0** (`mita_3.40.0_linux_amd64.tar.gz` /
`mita_3.40.0_linux_arm64.tar.gz`, SHA-256 from the upstream `.sha256.txt`
files, recorded in `docker/Dockerfile`).

Official sing-box has no mieru inbound, which is why mieru is not part of the
sing-box integration.

## Contract

- `internals.integrations.mieru` on StartXray, or `POST /node/mieru/sync`:
  `{ enabled, listen, listenPort, transport: "TCP"|"UDP", users: [{name, password}],
  mtu?, userHintIsMandatory?, trafficPattern?: { seed, unlockAll? } }`
- `GET /node/mieru/status`: process, port, transport, user count, version, logs.
- `GET /node/mieru/traffic`: `{ users: [{ name, upBytes, downBytes }] }`, from the
  official `mita get metrics` (management socket, `users` section:
  `UploadBytes` = client to server, `DownloadBytes` = server to client).
  mita counts in memory; the node reads it again right before every mita stop
  and keeps its own totals, so the values are cumulative for the node process
  lifetime (same semantics as qWDTT / AWG / olcRTC). mita reloads a periodic
  dump (`/var/lib/mita/metrics.pb`) at start; the node deletes it before every
  start so counters are never charged twice (`MITA_METRICS_DUMP_FILE`
  overrides the path).

## Runtime

- `mita run` in the foreground with `MITA_CONFIG_JSON_FILE`,
  `MITA_UDS_PATH=/var/lib/remnawave/mieru/mita.sock` and `MITA_INSECURE_UDS=1`
  (no `mita` system user; the socket sits in a 0700 directory).
- Config: `/var/lib/remnawave/mieru/server.json` (0600), rebuilt on every
  sync; a change restarts mita.
- Default port **56011**, one binding, TCP or UDP. Port 443 is refused (Xray).
- `mita run` stays up when its proxy cannot bind, so the node probes the port
  first (`TCP|UDP port N is already in use`) and then waits for
  `mita status` to say `RUNNING`; a bind failure in mita's log fails the sync.
- Egress is mita's default: no egress proxies or rules, so DIRECT. Users get
  no `allowPrivateIP` / `allowLoopbackIP`, so clients cannot reach the node's
  loopback or private networks. No TUN, no NAT, no extra capabilities.
- Env overrides: `MITA_BIN`, `MIERU_CONFIG_DIR`.
