# OpenCanary decoys

For protocols where a believable conversation matters (FTP, telnet, MySQL, MSSQL, RDP, VNC,
Redis, an HTTP login page), flensburg relies on [OpenCanary](https://github.com/thinkst/opencanary)
(BSD-3-Clause), run in its own container from the image `ghcr.io/mmesenasco/flensburg-opencanary`.

## How the two fit together

- **One source of truth.** The OpenCanary configuration is generated from the `opencanary` rules
  in `flensburg.yaml`, so the ports never disagree:

  ```sh
  docker compose run --rm --no-deps -T flensburg opencanary-config /etc/flensburg/flensburg.yaml \
    > opencanary.conf.new && mv opencanary.conf.new opencanary.conf
  ```

  The temporary file matters: with a plain `> opencanary.conf`, an error leaves an empty file
  that OpenCanary cannot read.

  Every module not named in the rules is switched off. Modules that answer over UDP (`ntp`,
  `snmp`, `tftp`, `sip`) and `portscan` cannot be enabled. Re-run the command after changing
  the rules, then `docker compose up -d`.
- **No network output.** OpenCanary only writes JSON lines to a file on a shared volume,
  rotated at `opencanary.log_max_bytes` (32 MiB) with one backup. flensburg follows that file and
  republishes each event as a `decoy` record in its archive and feed. The position in the log
  is saved, so a restart neither repeats nor skips events.
- **Credentials.** Unless `opencanary.capture_credentials` is on, usernames, passwords,
  hashes, tokens and Redis `AUTH` arguments are replaced by `[redacted]` before anything is
  stored.
- **Health.** `/v1/status` reports `opencanary.stale` when the log has been silent for longer
  than `opencanary.stale_after_s` (1 hour). On a public address a silent decoy usually means
  OpenCanary is down.

## Changes to OpenCanary in the image

The image applies a few small edits to OpenCanary 0.9.10 when it is built
(`opencanary/patch.py`; the build fails if OpenCanary changes and an edit no longer applies):

- **MSSQL:** the password of a SQL login is decoded again (on Python 3 the original code lost
  it silently). The login packet's client library, application and host names were already
  logged; the console shows them as what the client says about itself.
- **RDP:** besides the `mstshash` cookie (`USERNAME`), the protocols the client requests
  (`RDP_PROTOCOLS`: standard RDP, TLS, CredSSP…) and a load-balancer routing token
  (`RDP_ROUTING_TOKEN`) when there is one.
- **MySQL:** the challenge the decoy sent (`SALT`), so that a response can be checked offline.
- **VNC:** the protocol version the client asked for (`VNC Client Version`).

The edits stay under OpenCanary's BSD-3-Clause licence.

## Container privileges

Like flensburg, the OpenCanary container runs as root with every capability dropped except
`NET_BIND_SERVICE` (to listen below port 1024), a read-only filesystem, `no-new-privileges`,
a 192 MB memory limit and a small tmpfs for `/tmp`.

## Records

```json
{"schema":"flensburg/1","seq":812,"ts":"...","sensor":"flensburg-vps-01","kind":"decoy",
 "src_ip":"198.51.100.7","src_port":45558,"dst_port":21,"proto":"tcp",
 "detail":{"handler":"opencanary","module":"ftp","logtype":2000,
           "logdata":{"PASSWORD":"[redacted]","USERNAME":"[redacted]"},
           "redacted":true,"decoy_time":"..."}}
```

`logtype` is OpenCanary's event code; `module` is derived from it. `logdata` keeps
OpenCanary's own field names, truncated and escaped.
