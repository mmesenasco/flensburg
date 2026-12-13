# Security policy

flensburg is designed on the assumption that the sensor itself will be attacked and may one day be
compromised. The design goal is that a compromised sensor can, at worst, publish false records.
It holds no credentials for any other system and opens no connections towards the internal
network.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting for this repository
(*Security → Report a vulnerability*). Do not open a public issue for security problems.

## Hardening principles

- Everything a client sends is attacker data: truncated, never interpreted, safely encoded.
- Every resource has a fixed limit; past it flensburg drops and counts.
- No UDP answers, ever (no amplification).
- The feed is read-only, needs TLS and either mutual TLS or tokens with an address allow-list.
- Containers run with a read-only filesystem and only the capabilities they need (NET_RAW and
  NET_BIND_SERVICE). The process is root inside the container, because Docker gives added
  capabilities only to root, but it holds no other capability.
