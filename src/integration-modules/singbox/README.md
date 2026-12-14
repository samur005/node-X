# Remnawave X sing-box integration

This supervisor runs the **official** [sing-box](https://github.com/SagerNet/sing-box)
binary (`/usr/local/bin/sing-box`) as a sidecar next to Xray. Combined Remnawave X
work is AGPL-3.0-only. sing-box itself is GPL-3.0-or-later with an additional
restriction: a derivative may not use the name. We do not rebrand the executable
or vendor its source as if it were our core.

Pinned release: **v1.14.7**. The official linux-amd64 / linux-arm64 tarballs
(SHA-256 in `docker/Dockerfile`) still provide LICENSE and `libcronet.so`; the
executable is built in `docker/Dockerfile` from the unmodified v1.14.7 source
(commit checked) with the upstream release tags of the linux purego variant
plus `with_v2ray_api`, which official releases leave out (see Traffic).

## Inbounds

One sing-box process, one `config.json`, one `direct` outbound (no TUN, no
MASQUERADE, no extra `NET_ADMIN`). Both come from the same
`POST /node/singbox/sync` payload (`internals.integrations.singbox`), which
has an `anytls` and a `naive` section; either may be `null`.

- **AnyTLS**: TCP, default port 56010, never :443.
- **naive**: default port 56012, never :443. `network` is `tcp` (HTTP/2),
  `udp` (HTTP/3 over QUIC) or `both` on the same port (sing-box default when
  `network` is omitted). Users are sent as `{ name, password }` and written as
  sing-box `username` / `password`. Optional `quicCongestionControl`
  (`bbr`, `cubic`, `reno`). TLS sources are the same as AnyTLS: panel PEM,
  node-local files, or a self-signed certificate (test use only: real naive
  clients expect a valid certificate).

### naive and AnyTLS: certificate auto-discovery (`tls.auto`)

With `tls: { enabled: true, auto: true, serverName?, autoDomains? }` the node
looks for an existing certificate instead of receiving one:

- Names: `serverName` (SNI) first, then `autoDomains` (the panel sends the
  public host names of this node). IP addresses are never matched.
- Where (in this order; `SINGBOX_CERT_SEARCH_PATHS=/a:/b` is searched first):
  `/etc/letsencrypt/live` (certbot, also what remnawave-reverse-proxy uses,
  wildcard and `-0001` lineages included), `/root/.acme.sh` and `~/.acme.sh`
  (`<domain>/`, `<domain>_ecc/`), `/acme.sh`, Caddy storage
  (`/var/lib/caddy/.local/share/caddy/certificates`,
  `/root/.local/share/caddy/certificates`, `/data/caddy/certificates`,
  `/var/lib/remnawave/caddy-data/caddy/certificates`), `/etc/nginx/ssl`,
  `/etc/remnawave/certs`, `/var/lib/remnawave/certs`.
- Rules: exact DNS SAN beats a wildcard (`*.parent` covers one label); expired
  and not-yet-valid certificates are skipped; the private key must belong to
  the certificate (public keys compared); longest validity wins, then a full
  chain over a bare leaf.
- No fallback: when nothing matches, that inbound is not started and the
  sync / status report why (what was searched, what was skipped). The other
  inbound on the same node keeps running. There is no silent self-signed
  fallback, because links of an `auto` listener do not carry `insecure=1`.
- AnyTLS accepts `tls.auto` the same way as naive (panel `cert_source=auto`).
- Renewals: files are re-read when mtime/size change; the lookup runs on every
  sync and every 6 h (`SINGBOX_CERT_RECHECK_MS`). sing-box is restarted only
  when the chosen file or its content changed.
- Status `inbounds.naive.certificate` / `inbounds.anytls.certificate`: chosen `certificatePath`, `keyPath`,
  matched `domain`, `wildcard`, `notAfter`, `subject`, `issuer` (never key
  contents).

node-X runs in Docker, so the certificate directory must be mounted into the
container, read-only is enough. `/etc/letsencrypt/live` holds symlinks into
`archive/`, so mount the whole directory:

```yaml
services:
  remnanode:
    volumes:
      - /etc/letsencrypt:/etc/letsencrypt:ro
      # acme.sh:  - /root/.acme.sh:/root/.acme.sh:ro
      # Caddy (same compose file): - caddy_data:/var/lib/remnawave/caddy-data:ro
```

Both inbounds egress `direct`, but a client cannot reach the node's loopback
or private networks: a `resolve` rule followed by `ip_is_private` -> `reject`,
scoped to the `anytls-in` and `naive-in` tags (a local DNS server is added for
the resolve step). Before this, AnyTLS clients could reach loopback.

mieru is not an inbound here: it is the official `mita` binary, supervised
as its own sidecar. TrustTunnel, when added, will be a separate official binary too.

## Traffic (per user)

`GET /node/singbox/traffic` returns `{ statsSupported, users: [{ protocol:
"anytls"|"naive", name, upBytes, downBytes }] }`.

- Source: sing-box's official V2Ray API StatsService
  (`experimental.v2ray_api`, gRPC on `127.0.0.1:56113`, override
  `SINGBOX_STATS_LISTEN=127.0.0.1:PORT`). Every user of our inbounds is listed
  in `stats.users`; sing-box counts `user>>>NAME>>>traffic>>>uplink|downlink`
  (uplink = from the client).
- AnyTLS users are written as `anytls:NAME` (AnyTLS auth is password-only,
  the name is only a label) so a panel user's AnyTLS and naive counters stay
  apart; naive usernames are the basic-auth login and are unchanged.
- sing-box keeps counters in memory, and every config change restarts it. The
  node reads the counters right before it stops sing-box and folds them into
  its own totals, so the endpoint is cumulative for the node process lifetime
  (same semantics as qWDTT / AWG / olcRTC; the panel charges the difference
  and treats a lower value as a node restart).
- A binary without the `with_v2ray_api` tag (`sing-box version` → `Tags:`),
  e.g. a plain official release via `SINGBOX_BIN`, runs without the API and
  reports `statsSupported: false`. If the stats port is taken, sing-box still
  starts, without per-user counters (warning in the log).

## Files

- Config: `/var/lib/remnawave/singbox/config.json`
- AnyTLS cert/key (when the panel sends PEM or asks for self-signed):
  `/var/lib/remnawave/singbox/anytls-cert.pem`, `anytls-key.pem`
- naive cert/key: `naive-cert.pem`, `naive-key.pem`
- Env overrides: `SINGBOX_BIN`, `SINGBOX_CONFIG_DIR`

A taken listen port fails the sync with `TCP port N is already in use` (or
`UDP port N ...` for the naive QUIC listener). The probe runs only while our
own sing-box is not running, so a re-sync of an unchanged config keeps the
process.
