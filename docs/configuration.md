# Configuration

metox reads one YAML file. Unknown keys are rejected and every limit has a bounded default.
Check a file with:

```sh
metox check-config /etc/metox/metox.yaml
```

A complete example is in [`examples/metox.yaml`](../examples/metox.yaml).

## Ports

Forward every TCP port of the public address to the sensor, except the ports of real services.
List those ports, and the feed port, under `ports.exclude`.

Each rule gives one handler to one or more ports. A port can have only one handler.
Ports accept numbers, `"a-b"` ranges, or lists of both.

| Handler | Options | What happens |
|---|---|---|
| `tarpit` | `style`: `ssh`, `http`, `smtp`, `banner` | the client is kept busy, within the `tarpit` limits |
| `opencanary` | `module`: one OpenCanary TCP module, one port per rule | OpenCanary answers; metox reads its log |
| `listener` | – | metox reads the first bytes the client sends and answers little or nothing |
| *(none)* | – | the port is recorded from its SYN packets only |

OpenCanary modules that answer over UDP (`ntp`, `snmp`, `tftp`, `sip`) are not allowed, because
an answering UDP service can be used for amplification. `portscan` is not allowed either: the
metox SYN sniffer does that job.

## UDP

`udp.enabled` (default `false`) records packets on `udp.ports`. metox never answers UDP.

## Limits

| Section | Key | Default |
|---|---|---|
| `tarpit` | `max_connections` | 512 |
| | `max_per_source` | 4 |
| | `max_duration_s` | 3600 |
| | `interval_s` | 10 |
| | `max_bytes_per_s` | 8192 |
| `listener` | `read_limit_bytes` | 2048 |
| | `read_timeout_s` | 10 |
| | `max_connections` | 256 |
| | `max_per_source` | 8 |
| | `capture_credentials` | `false` |
| `archive` | `retention_days` | 7 |
| | `max_bytes` | 2 GiB |
| `summary` | `window_s` | 300 |
| `budget` | `memory_mb` | 256 |
| | `queue_max` | 50000 |

## Feed

The feed is on by default and must be protected:

- `tls_cert` and `tls_key` are required;
- set `client_ca` for mutual TLS (recommended), or `tokens_file` with `allow_from`;
- the feed port must be listed in `ports.exclude`.

## Push

Off by default. When enabled, `url` must use `https://`. `max_rate: 0` removes the rate limit and
is meant for load tests from a lab machine, not from a DMZ.
