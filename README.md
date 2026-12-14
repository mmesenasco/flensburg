# flensburg

**An SDR for the Internet.** A software-defined radio has an antenna that picks up whatever is
on the air and a receiver that lets you tune in, filter and look at it. flensburg does the same
with Internet background noise: the scans, login attempts and probes that hit every public
address all day, on ports where no real service runs.

It has two parts:

| | What it is | Where it runs |
|---|---|---|
| **Flensburg - Antenna** | a small passive sensor: records every SYN on the forwarded ports, reads what clients send, runs decoys and tarpits, archives 7 days and serves it all through a read-only HTTPS feed | a DMZ behind a firewall, or a cheap VPS; the whole stack fits in 1 GB of RAM |
| **Flensburg - Console** | the receiver: a live world map, a port spectrum and waterfall, and very granular filters, with geolocation and IoC lists added to every record | anywhere that can reach the feed, for example a home server or a small Docker Swarm |

```
Internet ──► firewall ──(unused TCP ports)──► Antenna ──(read-only HTTPS feed)──► Console ──► browser
                                                         └─► any other consumer (SIEM, scripts…)
```

The console always connects out to the antenna, never the other way round, and any number of
consumers can read the same feed at the same time.

> **Status:** the antenna is at 0.1.0, its first release (see [CHANGELOG](CHANGELOG.md)); the
> live stream and the console are on `main` and in the `edge` images (see [Roadmap](#roadmap)).

## The antenna

### What it does

- **Sees every forwarded port.** A passive SYN sniffer records who touches which port, with
  light TCP fingerprint fields (TTL, window, options).
- **Listens where it is worth it.** On selected ports it reads the first bytes a client sends
  (SMB, Docker API, Elasticsearch, Modbus…) and answers little or nothing.
- **Runs OpenCanary decoys** in a separate container for protocols that need a believable
  conversation (FTP, telnet, MySQL, RDP…), and republishes their log.
- **Tarpits** automated scanners on SSH, SMTP and telnet-like ports, within strict limits.
- **Plays along with Telnet bots** in a make-believe BusyBox shell, recording every command and
  the addresses they want to download from, without executing or fetching anything.
- **Two outputs:** *raw* (one record per packet or connection, also handy for load testing
  whatever consumes it) and *summary* (one record per source per time window).

### What it does not do

It is not a high-interaction honeypot, not an IDS, and it never blocks, answers back or acts on
anything outside itself. It never answers UDP.

## The console

A live view of one or more antennas, like the screen of an SDR receiver:

- **World map** of sources: red when an address is in an IoC list, yellow otherwise; points grow
  with activity and fade with age.
- **Spectrum and waterfall** of destination ports, with more room for the low ports; click to
  tune in.
- **Filters on almost every field:** antenna, record kind, transport, ports and sources (only /
  never, ranges and CIDR), country, network (AS), IoC list, content (text or regex) and time
  window. They live in the address, so a view can be bookmarked or shared.
- **Enrichment:** DB-IP Lite geolocation (CC BY 4.0) or a MaxMind-format database of your own;
  IoC lists from abuse.ch Feodo Tracker and Spamhaus DROP, or lists of your own with a key.
- **Deploy** as a Docker Swarm stack, for example a Portainer Git stack.

See [`docs/console.md`](docs/console.md).

## How data leaves the sensor

By default nothing leaves on its own: **consumers pull** from a read-only HTTPS feed.

| Endpoint | Content |
|---|---|
| `GET /v1/records?after=<seq>&limit=<n>` | raw records, JSON Lines, with a cursor |
| `GET /v1/summaries?after=<seq>` | per-source summaries |
| `GET /v1/scanners.txt?window=24h` | plain list of source addresses, one per line |
| `GET /v1/stream?after=<seq>` | live stream (Server-Sent Events) |
| `GET /v1/status` | version, counters, archive window, health |

The plain address list works as-is with firewall URL aliases and most indicator-feed readers.
All endpoints are available; see [`docs/feed.md`](docs/feed.md) for the reading
loop, access control and a script that creates the certificates.

For labs and load tests, records can also be pushed, and recorded traffic replayed at higher
rates: see [`docs/load-test.md`](docs/load-test.md).

Pulling means the DMZ never opens a connection towards the internal network: a compromised
sensor has no path inward and holds no credentials for anything inside. An optional webhook
push exists for labs and load tests.

## Deployment model

```
Internet ──► firewall ──(forward all unused TCP ports)──► flensburg  (DMZ or VPS)
                                                            ▲
internal network ── consumer ──(HTTPS, mutual TLS)──────────┘
```

Firewall rules, in short: forward every TCP port except those of real services; allow the
consumer to reach the feed port; block everything from the DMZ towards the internal network;
block outbound traffic from the sensor except NTP and DNS.

Guides: [VPS](docs/deploy-vps.md), [DMZ behind your firewall](docs/deploy-dmz.md),
[hardening](docs/hardening.md).

## Resource budget

| Part | Budget |
|---|---|
| flensburg | 256 MB RAM |
| OpenCanary | 192 MB RAM |
| archive | 7 days, 2 GB on disk |

Limits live in the code and in the compose file. When a limit is reached flensburg drops and
counts; it never grows without bound.

## Configuration

See [`examples/flensburg.yaml`](examples/flensburg.yaml) and [`docs/configuration.md`](docs/configuration.md).

```sh
pip install .
flensburg check-config examples/flensburg.yaml
sudo flensburg run examples/flensburg.yaml   # or give the process CAP_NET_RAW
```

To try it on a small VPS, see [`docs/deploy-vps.md`](docs/deploy-vps.md).

## Roadmap

1. Skeleton and configuration model *(done)*
2. SYN sniffer and raw records *(done)*
3. Ring archive and HTTPS feed *(done)*
4. Listeners with protocol detection *(done)*
5. OpenCanary container and log reader *(done)*
6. Summaries and the address list *(done)*
7. Tarpits *(done)*
8. Optional push, `flensburg replay`, memory budget test in CI *(done)*
9. Deployment and hardening guides *(done)*
10. Live stream and Flensburg - Console *(in progress)*

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
