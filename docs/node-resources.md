# Node resource telemetry

The existing authenticated node system-stats API sends optional resource metrics. Older
agents and controllers continue to work; unavailable metrics are never represented as a
synthetic zero. The dashboard can still show existing CPU model/core count and RAM values.

- CPU frequency is the mean of valid guest-reported MHz readings, not a rated turbo clock.
- RAM usage subtracts Linux MemAvailable; swap uses kernel total/free counters.
- Disk usage is for the filesystem backing the node container's root. If Docker is on
  a dedicated partition, it is the node's storage partition, not the VPS root disk.
- To show the host distro instead of the kernel version, optionally add the read-only
  bind mount `/etc/os-release:/run/remnawave-host/os-release:ro`. No privileged new
  capability, environment secret, node API, or database migration is required.
