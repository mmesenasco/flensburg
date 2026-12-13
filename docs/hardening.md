# Hardening

flensburg is built on the assumption that the sensor will be attacked and may one day be
compromised. The goal: a compromised sensor can, at worst, publish false records.

## What the software does

- **Untrusted input.** Everything a client sends is truncated, escaped, never interpreted.
  Protocol recognition checks every length before using it.
- **Fixed limits** on connections (total and per source), read sizes, durations, bandwidth,
  queue length, sources per summary window, scanner list size and archive size. Past a limit,
  flensburg drops and counts; memory never grows without bound (checked in CI).
- **No answers over UDP,** ever: no amplification.
- **Listeners never answer;** tarpits answer only with meaningless, slow output; OpenCanary
  modules that answer over UDP cannot be enabled.
- **Credentials** tried by clients are removed before storage unless explicitly kept.
- **Feed:** read-only, TLS required, mutual TLS or tokens with an address allow-list, rate
  limited, fixed paths and parameters, bounded answers, no server banner.
- **No credentials towards other systems** on the sensor when the feed is used (pull).

## What the deployment should do

| Area | Recommendation |
|---|---|
| Network | DMZ with one interface; no traffic towards the internal network; outbound only DNS and NTP (see [deploy-dmz.md](deploy-dmz.md)) |
| Containers | as in `compose.example.yaml`: read-only filesystem, `no-new-privileges`, all capabilities dropped except `NET_RAW` and `NET_BIND_SERVICE` (OpenCanary: only the latter), memory, CPU and process limits |
| SSH | keys only (`PasswordAuthentication no`), not on a decoy or tarpit port, reachable only from your admin address |
| Updates | `docker compose pull && docker compose up -d` from a maintenance window in which outbound HTTPS is opened; Debian security updates with `unattended-upgrades` |
| Certificates | keep `ca.key` off the sensor; one client certificate per consumer, so one can be replaced without touching the others |
| Monitoring | poll `/v1/status` from the consumer: no answer, `opencanary.stale: true` or growing `dropped_*` counters are worth a look |
| Disk | archive on its own volume; the archive limit (2 GB by default) must fit the disk with room to spare |

## Why the containers run as root

Docker gives added capabilities only to root inside the container. The process is root, but
holds no capability except the two it needs: without `CAP_DAC_OVERRIDE`, `CAP_CHOWN` or
`CAP_FOWNER` it cannot read or change files it does not own, and `no-new-privileges` blocks any
way to gain more. The filesystem is read-only except the archive and log volumes.

## If you suspect the sensor is compromised

1. Block it at the firewall (both directions) and stop the stack.
2. Keep the archive volume and the container logs for analysis.
3. Reinstall the machine from scratch; do not reuse the feed certificate or key.
4. Issue a new feed certificate, and revoke the client certificates if they were on the sensor
   (they should not be).
