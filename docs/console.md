# Flensburg - Console

The console is the receiver: a live view of one or more antennas (the flensburg sensors) on a
world map, with a port "waterfall" like a software-defined radio and filters for almost every
field. It runs anywhere that can reach the antenna feed, for example a home server or a small
Docker Swarm, and it can run next to any other consumer of the same feed.

```
antenna (VPS or DMZ) ── /v1/stream ──► console ── browser
          ▲                              │
          └────── the console connects out; nothing connects to it but browsers
```

## What it shows

- **Map.** One point per source address, placed with a geolocation database. Red: the address
  is in at least one IoC list. Yellow: it is not. Points grow with the number of events and fade
  as they get older. When an antenna's position is set, each new event draws a short line from
  the source to the antenna. Click a point to show only that source.
- **Spectrum and waterfall.** Destination ports across, time downwards (one row every 2 seconds).
  Low ports get more room: 0–1023 take 45% of the width, 1024–9999 30%, the rest 25%. Click to
  filter on the ports around the pointer.
- **Live list**, newest first, with a detail view of every record (full `detail`, place, network,
  matching IoC lists).
- **Top lists** of ports, countries, networks (AS), sources and protocols seen in data. Click a
  line to add it to the filters.
- **Status** of each antenna, IoC list and the geolocation database.

## Filters

All filters apply to the map, the waterfall, the lists and the counters at once:

| Filter | Values |
|---|---|
| Window | last 5 min, 15 min, 1 h, 6 h, or everything in memory |
| Antennas, record kinds, transport | check boxes |
| IoC lists | listed or not / only listed / only unlisted, and which lists |
| Destination ports | "only" and "never" lists: `22, 80, 8000-8100` |
| Sources | "only" and "never" lists of addresses and networks: `198.51.100.0/24`, `2001:db8::` |
| Country | ISO codes, "only" and "never" |
| Network | AS numbers, "only" and "never" |
| Content | text found anywhere in the record detail, or `/regex/`; "only records with data" |

Filters live in the address (`#ioc=yes&ports=22`), so a view can be bookmarked or shared. The
browser keeps up to 60 000 records; the console keeps the last `buffer` records (20 000) for
browsers that open later.

## Enrichment

**Geolocation.** By default the console downloads the free DB-IP Lite city and ASN databases
(CC BY 4.0) at start and refreshes them monthly; the map shows the required attribution. To use
another MaxMind-format database (for example MaxMind GeoLite2, which needs a free account and a
key), set `geo.path`, `geo.asn_path` and `geo.attribution` and keep the files up to date
yourself.

**IoC lists.** Lists are downloaded by the console from their publishers at run time and used
under their terms; none is copied into this project.

| Preset | Source | Terms |
|---|---|---|
| `feodo` | abuse.ch Feodo Tracker botnet C2 addresses | CC0 |
| `spamhaus-drop` | Spamhaus DROP (networks run by criminals) | free, under the Spamhaus DROP terms of use |

Other lists can be added under `ioc.feeds`: a URL, a format (`lines` for one address or network
per line, `spamhaus-json`), a refresh interval and, for lists that need a key, a header name and
a file holding the key. The last good copy of each list is kept in `data_dir` and used when the
publisher does not answer.

## Configuration

See [`examples/console.yaml`](../examples/console.yaml). Unknown keys are rejected;
`flensburg-console check-config console.yaml` validates a file and summarises it.

| Key | Default | Meaning |
|---|---|---|
| `antennas[].url` | | base URL of the antenna feed (`https://…:8843`) |
| `antennas[].ca_file` | | CA that signed the feed certificate (`clients-ca.crt`) |
| `antennas[].client_cert`, `client_key` | | client certificate for mutual TLS |
| `antennas[].token_file` | | or a bearer token, for feeds that use tokens |
| `antennas[].records` | `all` | `all` or `summary` |
| `antennas[].backlog` | 2000 | records to load from the antenna when the console starts |
| `antennas[].lat`, `lon` | | where the antenna is (optional) |
| `geo.download` | `dbip` | `dbip` or `none` |
| `ioc.presets` | `[feodo, spamhaus-drop]` | lists offered without a key |
| `web.port` | 8080 | |
| `web.users_file` | | optional basic authentication |
| `web.max_clients` | 16 | browsers at once |
| `web.max_rate` | 500 | records per second sent to each browser; the rest is counted as skipped |
| `buffer` | 20000 | records kept for browsers that open later |

The console resumes each antenna from the last record it saw after a disconnect, so a network
break does not lose records (as long as the antenna still has them in its archive).

## Access

The console has no accounts of its own. Either publish it only behind a reverse proxy that
authenticates, or set `web.users_file` to a file of `user:hash` lines (one per person):

```sh
flensburg-console hash-password      # prints the hash to put after "user:"
```

The page sends a strict Content-Security-Policy, loads nothing from other sites and needs no
outbound access from the browser.

## Running it on Docker Swarm

1. Where the antenna certificates were made, add a client certificate for the console:

   ```sh
   sh make-feed-certs.sh <antenna address> console
   ```

   The antenna needs no change: it already trusts every client signed by its CA. If the antenna
   feed has `allow_from` set, or a firewall in front of it, add the public address the console
   connects from.

2. Create the secrets and the configuration on a manager node, as described at the top of
   [`examples/console-stack.yaml`](../examples/console-stack.yaml), and deploy that stack (for
   example as a Git stack in Portainer). The image is `ghcr.io/mmesenasco/flensburg-console`,
   for `linux/amd64` and `linux/arm64`.

3. Open `http://<node>:8098/`.

The container runs as an unprivileged user with a read-only root file system. It uses around
100–200 MB of memory; the geolocation databases (about 135 MB on disk, in the data volume) are
read through memory mapping.
