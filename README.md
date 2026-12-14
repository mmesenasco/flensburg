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

> **Status:** the antenna is at 0.1.0, its first release; since then it has gained a live
> stream and a make-believe Telnet shell. The console is feature-rich and in daily use, on `main`
> and in the `edge` images. See [Status](#status) and the [CHANGELOG](CHANGELOG.md).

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
- **Records HTTP header names** in the order and case the client sent them, a strong hint of the
  tool behind a request.
- **Two outputs:** *raw* (one record per packet or connection, also handy for load testing
  whatever consumes it) and *summary* (one record per source per time window).

### What it does not do

It is not a high-interaction honeypot, not an IDS, and it never blocks, answers back or acts on
anything outside itself. It never answers UDP.

## The console

A receiver for one or more antennas, like the screen of an SDR. It shows the traffic live,
remembers it, explains it and tells you which records deserve a closer look.

### Watching

- **World map** of sources: red when an address is in an IoC list, yellow when it is not, grey
  for declared research scanners; points grow with activity and fade with age.
- **Spectrum and waterfall** of destination ports, with more room for the low ports; click to
  tune in. A **squelch** slider hides weak signals (or only shows them), and optional **audio**
  turns the traffic into sound: pitch by port, timbre by kind, pan by longitude.
- **Live list with an interest level** (0–3) on every record and the reasons as icons: a new or
  returning source, a known exploit (in CISA KEV or not), a login, shell commands, a dropper, a
  password made for this antenna, a pattern never seen before. Noise from research scanners is
  dimmed, repeats can be grouped by source, and a **Highlights** tab lists only what stands out.
- **Filters on almost every field:** antenna, record kind, transport, ports and sources (CIDR and
  ranges), country, network, cloud or Tor, IoC list and score, verdict, tag, label, activity per
  source, known exploits only, content (text or regex) and time window. They live in the
  address, so a view can be saved, bookmarked or shared.
- **Alerts** for new listed sources, spikes, first data on a port, new patterns, passwords made
  for the antenna and tag trends; a full-screen **wall display**.

### Understanding

- **Enrichment:** geolocation (DB-IP Lite or a MaxMind-format database), IoC lists (Feodo
  Tracker, Spamhaus DROP, IPsum with scores, lists of your own), known research scanners, cloud
  provider ranges and Tor exits, reverse DNS checked forward.
- **Reading payloads and protocols:** dissectors for HTTP, TLS (with the JA4 client
  fingerprint), RDP, SMB, MQTT, Redis, Docker and SSH; URLs and download servers named in
  payloads; a list of well-known exploits and probes with CVEs, CISA KEV flags and EPSS scores;
  CyberChef links.
- **Logins and shell sessions:** usernames, passwords and wordlists tried, the shape of the
  passwords, breach counts from Pwned Passwords (k-anonymity), every command typed in the
  Telnet shell.
- **Verdicts and tags** in the GreyNoise style: tool, exploit, activity, actor and network tags,
  and a verdict per source (benign, suspicious, malicious, unknown).
- **"What this means"** in plain words in every source profile.

### Investigating

- **Source profiles:** timeline, rhythm, port order, everything a source sent, its patterns,
  hop count from the TTL, source-port habits, neighbours in its /24, shell sessions, days it
  came back.
- **Patterns** of sources that share something: TCP fingerprint, HTTP client, TLS client,
  payload, exploit, download server, login, wordlist, command sequence, decoy action or port set,
  with members, activity and timing (together, in turn or independent).
- **Compare** two sources or two patterns; **network profiles** for an AS, a /24 or any CIDR.
- **Analysis:** campaigns, ports scanned together, weekday-by-hour rhythm, undeclared scanners,
  exploit arrival against KEV dates, daily changes and tag trends.
- **Looking further:** links to other services, RIPEstat routing facts (prefix age, RPKI, abuse
  contact), Shodan InternetDB and URLhaus on request, a draft abuse report, and a *Mirror* of
  how search engines and blocklists see each antenna.
- **Query:** read-only SQL over the history and the long memory.
- **Tarpit** view: who came in, how long they were held and why they left.

### Remembering

- 24 hours of records on disk: the console survives restarts and resumes each antenna exactly.
- 30 days of daily lines per source, pattern and tag (`memory.db`).
- Your own notes and labels on sources and patterns.
- Exports in CSV and JSON, and address lists (all sources, a pattern's members) for firewall URL
  aliases.

It deploys as a Docker Swarm stack, for example a Portainer Git stack. See
[`docs/console.md`](docs/console.md).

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

## Status

| Part | State |
|---|---|
| Antenna: SYN sniffer, listeners, OpenCanary decoys, tarpits, summaries, address list | done, released in 0.1.0 |
| Antenna: HTTPS feed with mutual TLS, push and replay for labs | done, released in 0.1.0 |
| Antenna: live stream (`/v1/stream`), exposed services in `/v1/status` | done, on `main` |
| Antenna: make-believe BusyBox shell for Telnet bots | done, on `main` |
| Console: live view, filters, enrichment, alerts, wall display | done, on `main` |
| Console: investigation, patterns, analysis, memory, query | done, on `main` |
| Console: protocol dissectors, exploits, logins, verdicts and tags | done, on `main` |
| Console: interest level and highlights | done, on `main` |
| Deployment and hardening guides | done |

Under consideration: backscatter analysis, clustering of sources, a daily written bulletin,
push notifications (MQTT, ntfy) and a second release with everything above.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
