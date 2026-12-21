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
| `shell` | – | a make-believe BusyBox shell behind Telnet: login, then commands, all recorded |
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

## Shell

The `shell` handler is for the Telnet bots that log into routers, cameras and DVRs with factory
passwords: Mirai and its many descendants. It is written for this project and plays along just
far enough for the bot to show what it came to install:

1. A telnet login prompt. `shell.login` decides who gets in:
   - `listed`: only the factory passwords in `shell.accept`, a built-in list of the usual ones;
   - `third` (default): the listed passwords, and anyone on the third try, so that bots which
     test a wrong password first, to spot honeypots, see a real refusal;
   - `any`: everyone.

   Telnet negotiation the bot sends before typing is kept out of the user name even when it
   arrives in pieces, and a user name made of another protocol's bytes never gets in.
2. A BusyBox prompt (`shell.hostname`, `shell.busybox_version`). It gives believable answers to
   what these bots check:
   - `/bin/busybox ECCHI` answers `ECCHI: applet not found`;
   - `echo -e` with octal and hex escapes;
   - `cat /proc/cpuinfo` shows an ARMv7 board;
   - `cat /bin/echo` and `cat /proc/self/exe` give a whole ARM ELF header;
   - `cat /proc/self/cmdline` and other `/proc` reads, with relative paths;
   - `&&` and `||` behave as in a shell (`cat x || cat y` answers once);
   - `wget` prints BusyBox's progress and "saved" (hidden by `2>/dev/null`, like the real
     one), and the file then shows in `ls`; `touch`, `rm`, `ls`, `ping`, `printf`;
   - `uname`, `ps`, `free`, `enable`, `system`, `shell`, `sh`.
3. **Nothing is executed and nothing is fetched.** `wget`, `curl`, `tftp` and `ftpget` only
   pretend. The addresses they name are recorded.
4. After three lines of another protocol's bytes (an RPC or TLS probe sent to Telnet), the shell
   hangs up (`ended: garbage`) instead of answering "not found" a hundred times.

When the connection ends, one `session` record carries:
- the logins tried;
- whether the bot got in;
- every command, up to `shell.max_commands`;
- the download addresses;
- the bytes written with `echo` (loaders that write their binary that way);
- why it ended;
- the raw input after the login.

Limits: `shell.session_timeout_s` (120 s), `shell.idle_timeout_s` (30 s),
`shell.max_input_bytes` (16 KB), `shell.max_connections` (64), `shell.max_per_source` (4);
past them the connection is closed and counted (`shell_refused_limit`). Passwords are replaced by
`[redacted]` unless `shell.capture_credentials` is on.

The examples put the shell on 23 and 2323, the two Telnet ports Mirai scans. OpenCanary's
`telnet` module only records logins, so they no longer use it.

## OpenCanary

`opencanary.enabled` turns on the decoy rules and the log reader. `opencanary.log_path` is the
shared log file, `opencanary.log_max_bytes` its rotation size, `opencanary.stale_after_s` the
silence after which `/v1/status` reports it stale, and `opencanary.capture_credentials` keeps
usernames and passwords (off by default). See [OpenCanary decoys](opencanary.md).

## UDP and ICMP

flensburg never answers UDP or ICMP; with these switched on it only records what arrives.

| Key | Default | |
|---|---|---|
| `udp.enabled` | false | record UDP datagrams addressed to this host |
| `udp.ports` | all | destination ports to record (`[]` for all) |
| `udp.payload_bytes` | 2048 | payload bytes kept in `bytes_b64`, up to 8192; `truncated` says when there was more |
| `icmp.enabled` | false | record ICMP and ICMPv6 addressed to this host |
| `udp.max_per_s`, `icmp.max_per_s` | 50 | records a second, beyond that only counted |
| `udp.max_per_source_per_min`, `icmp.max_per_source_per_min` | 20 | records a minute from one source |

**Why.** Most of it is scanning (DNS, SSDP, NTP, memcached probes; pings). The rest is
*backscatter*: answers to packets this host never sent. When someone sends spoofed requests
with this host's address as the source, the replies come here: DNS or NTP responses this host
never asked for (it is the target of a reflection attack, or part of one), and ICMP errors that
quote a packet "from" this host to a third party (its address is used as a forged source, often
in a SYN flood). The console reads both.

**This host's own traffic** (its DNS and NTP queries, its pings) is told apart without any
setting: the sniffer remembers where this host sent UDP, ICMP and SYNs in the last two minutes
and does not record the answers. The counter `ignored_own_reply` in the stats shows how many.

**The kernel still answers.** flensburg reads packets as they arrive, before the firewall, but
the operating system itself replies to a ping and sends "port unreachable" for a closed UDP port.
To keep the host silent, drop them on input (flensburg sees them anyway):

```
table inet flensburg_quiet {
  chain input {
    type filter hook input priority 0; policy accept;
    ct state established,related accept
    meta l4proto udp drop         # nothing listens on UDP; replies to this host pass above
    icmp type echo-request drop
    icmpv6 type echo-request drop
  }
}
```

Keep ICMPv6 neighbour discovery and ICMP "packet too big" accepted: the network needs them.

## Limits

| Section | Key | Default |
|---|---|---|
| `tarpit` | `max_connections` | 512 |
| | `max_per_source` | 4 |
| | `max_duration_s` | 3600 |
| | `interval_s` | 10 |
| | `max_bytes_per_s` | 8192 |
| `listener` | `read_limit_bytes` | 8192 |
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
