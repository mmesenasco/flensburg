# flensburg

flensburg is a small sensor that listens to Internet background noise: the scans, login attempts
and probes that hit every public address all day, on ports where no real service runs.

It is meant to sit in a DMZ behind a firewall, or on a cheap VPS, and to be cheap itself: the
whole stack fits in 1 GB of RAM.

> **Status: 0.1.0, first release** (see [CHANGELOG](CHANGELOG.md)). The sensor records SYN packets, what clients send to listener ports and
> what they try on OpenCanary decoys, holds automated scanners in tarpits, summarises everything
> per source, keeps 7 days in its archive and serves records, summaries and a scanner list
> through the HTTPS feed (see [Roadmap](#roadmap)).

## What it does

- **Sees every forwarded port.** A passive SYN sniffer records who touches which port, with
  light TCP fingerprint fields (TTL, window, options).
- **Listens where it is worth it.** On selected ports it reads the first bytes a client sends
  (SMB, Docker API, Elasticsearch, Modbus…) and answers little or nothing.
- **Runs OpenCanary decoys** in a separate container for protocols that need a believable
  conversation (FTP, telnet, MySQL, RDP…), and republishes their log.
- **Tarpits** automated scanners on SSH, SMTP and telnet-like ports, within strict limits.
- **Two outputs:** *raw* (one record per packet or connection, also handy for load testing
  whatever consumes it) and *summary* (one record per source per time window).

## What it does not do

It is not a high-interaction honeypot, not an IDS, and it never blocks, answers back or acts on
anything outside itself. It never answers UDP.

## Flensburg - Console

The repository also holds the receiver, **Flensburg - Console**: a live world map, a port
waterfall like a software-defined radio and very granular filters for one or more antennas,
with geolocation and IoC lists added to every record. It connects out to the antenna feed, so
it can run at home next to any other consumer. See [`docs/console.md`](docs/console.md).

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
