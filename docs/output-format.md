# Output format `wanze/1` (draft)

> Draft. Fields may still change before the first release; the version string will not.

Records are JSON objects, one per line (JSON Lines), UTF-8.

| Field | Type | Notes |
|---|---|---|
| `schema` | string | always `wanze/1`; reject versions you do not know |
| `seq` | integer | strictly increasing per sensor; use it as the feed cursor |
| `ts` | string | RFC 3339, UTC, millisecond precision |
| `sensor` | string | `sensor.name` from the configuration |
| `kind` | string | `syn`, `connect`, `payload`, `decoy`, `tarpit_enter`, `tarpit_exit`, `udp`, `summary` |
| `src_ip` | string | source address as seen by the sensor |
| `src_port` | integer | absent in summaries |
| `dst_port` | integer | absent in summaries |
| `proto` | string | `tcp` or `udp` |
| `detail` | object | depends on `kind`, see below |

Everything inside `detail` that comes from the client is attacker-controlled: it is truncated,
and bytes are given as escaped text plus base64, never interpreted.

## Planned `detail` contents

| `kind` | `detail` |
|---|---|
| `syn` | `ttl`, `window`, `tcp_options`, `flags` |
| `connect` | `handler` |
| `payload` | `handler`, `protocol` (best guess), `bytes_b64`, `text` (escaped, truncated), `truncated` |
| `decoy` | `module`, `logtype`, selected OpenCanary fields |
| `tarpit_enter` | `style` |
| `tarpit_exit` | `style`, `duration_s`, `bytes_sent`, `reason` |
| `udp` | `length`, `bytes_b64` (truncated) |
| `summary` | `window_start`, `window_end`, `ports`, `counts`, `protocols`, `tarpit_s`, `first_seen`, `last_seen` |
