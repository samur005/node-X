#!/bin/sh
# Official enfein/mieru server binary "mita" (GPL-3.0) is copied by the
# Dockerfile from the mita stage, unmodified. The node supervises it as a
# separate process; egress is mita's default DIRECT, so no TUN, NAT or extra
# capabilities are needed.
set -eu

mkdir -p /var/lib/remnawave/mieru
chmod 700 /var/lib/remnawave/mieru || true
echo "[integrations] mieru ready (official mita, direct egress)"
