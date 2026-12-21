# Output format `flensburg/1` (draft)

> Draft. Fields may still change before the first release; the version string will not.

Records are JSON objects, one per line (JSON Lines), UTF-8.

| Field | Type | Notes |
|---|---|---|
| `schema` | string | always `flensburg/1`; reject versions you do not know |
| `seq` | integer | strictly increasing per sensor; use it as the feed cursor |
| `ts` | string | RFC 3339, UTC, millisecond precision |
| `sensor` | string | `sensor.name` from the configuration |
| `kind` | string | `syn`, `connect`, `payload`, `decoy`, `session`, `tarpit_enter`, `tarpit_exit`, `udp`, `icmp`, `summary` |
| `src_ip` | string | source address as seen by the sensor |
| `src_port` | integer | absent in summaries |
| `dst_port` | integer | absent in summaries |
| `proto` | string | `tcp`, `udp` or `icmp` |
| `detail` | object | depends on `kind`, see below |

Everything inside `detail` that comes from the client is attacker-controlled: it is truncated,
and bytes are given as escaped text plus base64, never interpreted.

## Planned `detail` contents

| `kind` | `detail` |
|---|---|
| `syn` | `ttl`, `window`, `tcp_options`, `flags`, `port_state` (what the sensor has on that port: `open`, `tarpit`, or `closed` when nothing listens there) |
| `connect` | a listener connection where the client sent nothing: `handler`, `protocol` (`empty`), `bytes` (0), `timed_out`, `duration_ms` |
| `payload` | a listener connection with data: `handler`, `protocol` (best guess), `bytes`, `truncated` (the client sent more than was kept), `timed_out`, `duration_ms` (the whole connection), `first_byte_ms` (from the handshake to the first byte), `text` (escaped, first 256 bytes), `data_b64` (everything read, up to `listener.read_limit_bytes`), `redacted` (when credentials were removed), plus protocol fields below |
| `decoy` | `handler` (`opencanary`), `module`, `logtype`, `logdata` (OpenCanary's fields, truncated and escaped), `redacted`, `decoy_time` |
| `session` | `handler` (`shell`), `protocol` (`telnet`), `logins` (`[user, password]` pairs; passwords `[redacted]` unless `shell.capture_credentials`), `logged_in`, `commands`, `downloads` (addresses named by `wget`/`curl`/`tftp`/`ftpget`, never fetched), `echo_bytes`, `elf` (ELF binaries written byte by byte with `echo -ne`: `path`, `bytes`, `sha256`; nothing is run), `times_ms` (when each command came, from the start), `replies` (what the shell answered, first 240 bytes each), `accepted_by` (why the last login got in: `list`, `third try` of that connection, or `any`), `answered` (commands whose answer and next prompt were sent in full; fewer than `commands` means the bot left in the middle), `ended` (`closed`, `idle`, `timeout`, `limit`, `garbage`: another protocol's bytes sent to Telnet), `duration_ms`, `bytes`, `text`, `data_b64` (what the client sent after the login), `truncated` (a command longer than 4096 characters, or more input than `shell.max_input_bytes`) |
| `tarpit_enter` | `handler` (`tarpit`), `style` |
| `tarpit_exit` | `handler`, `style`, `reason` (`client_closed`, `max_duration`, `write_timeout`, `shutdown`), `duration_s`, `bytes_sent`, `bytes_received`, `data_b64` (what the client opened with: an SSH version line and key-exchange offer or a TLS hello, up to 2 KB, otherwise only its first line, up to 200 bytes; absent when it sent nothing) |
| `udp` | `ip_version`, `ttl`, `length`, `bytes_b64` (up to `udp.payload_bytes`), `truncated` (the datagram was longer than what is kept, or arrived in fragments) |
| `icmp` | `ip_version`, `ttl`, `length`, `type`, `code`, `name`; for errors `quoted` (the packet the error is about: `proto`, `src`, `dst`, `src_port`, `dst_port`), otherwise `bytes_b64` (up to 64 bytes). No ports. |
| `summary` | one per source per window: `window_start`, `window_end`, `first_seen`, `last_seen`, `counts` (records by kind), `ports` (most hit first, at most `summary.max_ports`), `ports_truncated`, `ports_other_hits`, `protocols` (listener guesses), `decoy_modules`, `tarpit_s` (seconds held in tarpits). No `src_port`/`dst_port`; `proto` is `tcp`, `udp` or `mixed`. |

All kinds above are produced. `seq` always increases but may skip values: in `summary` mode raw
records are numbered and summarised but not stored. A connection to a listener port usually gives two records: its `syn` and then its
`connect` or `payload`.

### Protocols recognised by listeners

`protocol` is a guess from the first bytes: `http`, `tls`, `ssh`, `smb`, `rdp`, `tpkt`
(ISO-on-TCP other than S7), `dnp3`, `redis`, `mqtt`, `sip`, `postgres`, `modbus`, `mongodb`, `enip`,
`adb`, `socks`, `ldap`, `mssql`, `frp`, `tns`, `iscsi`, `fox`, `s7`, `x11`, `ipmi`, `empty` or `unknown`. Some add fields:

| `protocol` | extra fields |
|---|---|
| `http` | `method`, `path`, `version`, `host`, `user_agent`, `headers` (header names in the order and case sent, at most 32) |
| `tls` | `record_version`, `sni`, `alpn` |
| `ssh` | `banner` |
| `smb` | `dialect` (`smb1`, `smb2`) |
| `postgres` | `message` |
| `modbus` | `unit`, `function` |
| `mongodb` | `opcode` |
| `enip` | `command` |
| `sip` | `request` |
| `tns` | `message`, `tns_command`, `tns_service_name`, `tns_sid`, `tns_program`, `tns_host`, `tns_user` |
| `iscsi` | `message`, `initiator`, `session_type`, `target` |
| `fox` | `message`, `fox_app`, `fox_app_version`, `fox_brand`, `fox_host`, `fox_os`, `fox_vm` (Niagara Fox, building automation) |
| `s7` | `message`, `src_tsap`, `dst_tsap` |
| `ipmi` | `message` |

Unless `listener.capture_credentials` is on, credentials are removed before anything is stored
(best effort): HTTP `Authorization`, `Proxy-Authorization` and `Cookie` headers, Redis `AUTH`
arguments, and the payload of MQTT `CONNECT` packets that carry a username or password.
