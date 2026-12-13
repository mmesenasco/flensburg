# Configuration

flensburg reads one YAML file. Unknown keys are rejected and every limit has a bounded default.
Check a file with:

```sh
flensburg check-config /etc/flensburg/flensburg.yaml
```

A complete example is in [`examples/flensburg.yaml`](../examples/flensburg.yaml).

## Ports

Forward every TCP port of the public address to the sensor, except the ports of real services.
List those ports, and the feed port, under `ports.exclude`.

Each rule gives one handler to one or more ports. A port can have only one handler.
Ports accept numbers, `"a-b"` ranges, or lists of both.

| Handler | Options | What happens |
|---|---|---|
| `tarpit` | `style`: `ssh`, `http`, `smtp`, `banner` | the client is kept busy, within the `tarpit` limits |
| `opencanary` | `module`: one OpenCanary TCP module, one port per rule | OpenCanary answers; flensburg reads its log |
| `listener` | – | flensburg reads the first bytes the client sends and answers little or nothing |
| *(none)* | – | the port is recorded from its SYN packets only |

OpenCanary modules that answer over UDP (`ntp`, `snmp`, `tftp`, `sip`) are not allowed, because
an answering UDP service can be used for amplification. `portscan` is not allowed either: the
flensburg SYN sniffer does that job.

## Tarpits

A tarpit keeps an automated client busy by answering very slowly and never finishing:

| `style` | what the client receives, one piece every `tarpit.interval_s` |
|---|---|
| `ssh` | endless lines before the SSH version string (allowed by RFC 4253) |
| `http` | `HTTP/1.1 200 OK`, then endless header lines |
| `smtp` | an endless multi-line `220-` greeting |
| `banner` | a few random bytes |

Limits: `tarpit.max_connections` in total (512), `tarpit.max_per_source` (4),
`tarpit.max_duration_s` per connection (1 hour) and `tarpit.max_bytes_per_s` for all tarpits
together (8 KB/s). Past a connection limit the connection is closed at once and counted
(`tarpit_refused_limit`); past the bandwidth limit a piece is skipped (`tarpit_throttled`). Each
connection gives a `tarpit_enter` and a `tarpit_exit` record; summaries add up the seconds.

**Port 22 is a tarpit in the examples:** move the real SSH server to another port (and list it in
`ports.exclude`) before starting.

## Listeners

A listener accepts the connection, reads what the client sends (at most
`listener.read_limit_bytes`, for at most `listener.read_timeout_s`), never answers, and closes
the connection with a reset. Each connection becomes one `payload` or `connect` record. Past
`listener.max_connections` in total or `listener.max_per_source` from one address, new
connections are closed at once and counted (`listener_refused_limit`). Credentials are removed
unless `listener.capture_credentials` is on.

## OpenCanary

`opencanary.enabled` turns on the decoy rules and the log reader. `opencanary.log_path` is the
shared log file, `opencanary.log_max_bytes` its rotation size, `opencanary.stale_after_s` the
silence after which `/v1/status` reports it stale, and `opencanary.capture_credentials` keeps
usernames and passwords (off by default). See [OpenCanary decoys](opencanary.md).

## UDP

`udp.enabled` (default `false`) records packets on `udp.ports`. flensburg never answers UDP.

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
| | `max_sources` | 50000 |
| | `max_ports` | 64 |
| `budget` | `memory_mb` | 256 |
| | `queue_max` | 50000 |
| | `stats_interval_s` | 60 |

## Feed

The feed is on by default and must be protected:

- `tls_cert` and `tls_key` are required;
- set `client_ca` for mutual TLS (recommended), or `tokens_file` with `allow_from`;
- the feed port must be listed in `ports.exclude`.

`feed.max_streams` (8) limits live streams at once and `feed.stream_buffer` (20000) is the
number of recent records kept in memory for them.

See [the feed](feed.md) for the endpoints, the reading loop and how to create certificates.

## Push

Off by default. When enabled, `url` must use `https://`; `client_cert` and `client_key` go
together. `records` selects `all` or only `summary` records. `max_rate: 0` removes the rate
limit and is meant for load tests from a lab machine, not from a DMZ. See
[Push and load testing](load-test.md).

## Mode and summaries

`mode` decides what is stored and served:

| `mode` | stored |
|---|---|
| `raw` | every record; no summaries |
| `summary` | only one `summary` record per source per `summary.window_s` (default 300 s) |
| `both` (default) | both |

Summaries are aligned to the clock and also written at shutdown, so a partial window is not
lost. One window tracks at most `summary.max_sources` sources (50000); further ones are counted
(`summary_sources_untracked`). The scanner list behind `/v1/scanners.txt` is kept in every
mode.

## Archive

Every record is stored in `archive.path` as JSON Lines segments. Whole segments are removed when
they are older than `archive.retention_days` or when the archive exceeds `archive.max_bytes`;
removed records are counted in `/v1/status`. After a restart, numbering continues.

## Debug output

`debug_output.stdout` and `debug_output.file` write an extra local copy of every record as JSON
Lines. Both are off by default. The file rotates once (to `<name>.1`) when it reaches
`debug_output.file_max_bytes` (64 MiB by default).
