# Changelog

## Unreleased

- **Antenna:** `check-config` and the start log say which handlers keep passwords.
- **Console, Practice:** triage cases from the records at the top interest level, with the
  console's reading revealed after the answers and a prediction settled from the long memory;
  three daily missions checked against the traffic; a daily logbook with the best catch and
  everything heard for the first time ever; points, ranks, streaks and the species of the week
  (`practice.db`).

- **Console, clearer interface:**
  - Analysis, Logins, Changes and Query move into an *Investigate* menu;
  - filter sections fold, show how many settings are active and stay open when they have some;
  - brighter secondary text, a wider side panel, full times in the live list, a longer Detail
    column;
  - tags of a source move from the profile's header into its Overview.

- **Antenna, shell:** `session` records keep when each command came (`times_ms`) and the start of
  each answer (`replies`), for a replay.
- **Console, source profile in tabs:** Overview, Activity, Content, Relations, Network, Look it
  up, Notes.
- **Console, bot families:** Mirai, Gafgyt, Mozi, Hajime, Kaiten and miners, and techniques
  (multi-architecture dropper, echo loader, SSH key, wiped tracks, killed rivals), from the
  commands sent, with the evidence; `family:` and `technique:` tags.
- **Console, relations:** the most similar sources, with reasons, and a graph of shared download
  servers and command scripts.
- **Console, replay** of shell sessions with their real timing.

- **Console, audio:** no more background hiss; past 25 notes a second only records at interest
  level 2 or more still play.

- **Console, tarpit and alerts:**
  - the interest level counts the tarpit: a minute or more held (two points from ten minutes),
    and a third visit within the hour;
  - a listed source gets its own alert only when its record reaches interest level 2
    (`alerts.new_listed_min_level`); the others are counted in one alert an hour;
  - buttons by kind of alert, with counts, to show one kind only;
  - the live list holds still while the pointer is on it, and a bar shows the reasons of the
    row under the pointer at once (tooltips never had time to appear).

- **Console, what is worth a click:**
  - every record carries an interest level (0–3) and the reasons for it: a new or returning
    source, a known exploit (in KEV or not), a login, shell commands, a dropper, a password made
    for the antenna, a pattern never seen before, a pattern shared by many, a rare tool;
  - declared research scanners' SYNs are dimmed; *Group repeats* shows one row per source;
  - icons for the reasons in the Detail column, and the tool or "port #N" when there is nothing
    else to say;
  - a *Highlights* tab with only the records above a chosen level, each with its reasons.

- **Antenna, shell handler:**
  - a make-believe BusyBox shell behind Telnet for Mirai-style bots: logins, every command and
    the download addresses, in `session` records;
  - nothing is executed or fetched;
  - the examples use it on 23 and 2323.
- **Console, sessions:**
  - shell sessions in the profile;
  - *Commands* patterns from normalised command sequences;
  - `activity:shell` and `tool:busybox-bot` tags.

- **Console, passwords:**
  - shape and length of the passwords tried;
  - passwords made for the antenna, with an alert;
  - breach counts from Pwned Passwords (k-anonymity).

- **Console, verdicts and tags:**
  - tool, exploit, activity, actor and network tags on every record;
  - a verdict per source (benign, suspicious, malicious, unknown) with filters;
  - top tags;
  - daily tag counts with trend alerts and an *Analysis → Trends* view.

- **Antenna:** `/v1/status` lists the services it exposes (`services`, `feed_port`).
- **Console:**
  - *CyberChef* links on payloads;
  - *Mirror*: how search engines and blocklists see each antenna.

- **Console, squelch and audio:**
  - a squelch slider (with inversion for weak signals);
  - live sonification of the traffic: pitch by port, timbre by kind, pan by longitude, and a
    hiss when traffic overflows.

- **Console, looking further:**
  - links to other services from profiles and networks;
  - RIPEstat routing facts (prefix age, RPKI, MOAS, abuse contact);
  - a draft abuse report;
  - EPSS scores for the known exploits.

- **Console, Analysis:**
  - campaign graphs, a matrix of ports scanned together with lift, and weekday-by-hour rhythm
    (stored hourly in the long memory);
  - undeclared scanners;
  - exploit arrival against CISA KEV dates;
  - "comes back on schedule" in profiles.

- **Console, reading protocols:**
  - dissectors for TLS (with JA4), RDP, SMB, MQTT, Redis, Docker and SSH;
  - a *TLS* pattern by JA4;
  - hop counts from the TTL, compared with the distance to the antenna;
  - how sources pick their source ports;
  - *Curious* patterns: new and rare.

- **Console, Tarpit tab:** sources that knocked and came in, time held, durations, reasons for
  leaving and the antennas' refusal counters. The Patterns tab gains the Login and Wordlist
  buttons.

- **Console, explanations and kinds of network:**
  - "What this means" in the source profile: who a research scanner is, why a source is red,
    and the TCP hint, exploits, wordlists and record kinds;
  - cloud provider ranges and Tor exit relays, as badges and as a filter;
  - URLhaus checks of the servers named in payloads, with an abuse.ch key;
  - the profile no longer squeezes its left column when a pattern label is long.

- **Console, Query:** read-only SQL over the history and the long memory, with an `ev` view of
  the records, examples, a 5-second and 1000-row limit (`web.sql`).

- **Console, logins and changes:**
  - usernames and passwords tried against the antennas, when they keep them, with new *Login*
    and *Wordlist* patterns;
  - an *only here* filter for sources a single antenna saw;
  - a *Changes* view comparing each day with the one before.

- **Console, reading payloads:** URLs and download servers read out of payloads ("Points to"),
  a list of well-known exploits and probes with their CVEs, CISA KEV flags, new *Known exploit*
  and *Points to* patterns and a "known exploits only" filter.

- **Live stream:** `/v1/stream` sends records as Server-Sent Events as soon as they are stored,
  resuming from a cursor or `Last-Event-ID`.
- **Flensburg - Console:** the receiver. A live world map, a port spectrum and waterfall and
  granular filters for one or more antennas, with geolocation (DB-IP Lite or a MaxMind-format
  database) and IoC lists (Feodo Tracker, Spamhaus DROP or lists of your own). Image
  `flensburg-console`; see `docs/console.md`.
- `make-feed-certs.sh` adds a client to an existing CA without touching the feed certificate.
- **Console, second round:**
  - IPsum as a scored IoC list, with a minimum-score filter;
  - known research scanners (OpenFilters internet-scanners) in grey, with a show / hide / only
    filter;
  - Shodan InternetDB in the record detail, on request;
  - 24 hours of history on disk: the console survives restarts, resumes each antenna exactly
    and exports over the whole period;
  - saved views; CSV and JSON exports; an address list for firewall URL aliases, with an
    optional token;
  - alerts: new listed source, spike on a port, first data on a port;
  - a colour per antenna and "seen by more than one antenna";
  - a full-screen wall display (`/?wall`);
  - the initial load is no longer cut by the per-browser rate limit, and short bursts pass;
  - its own logo;
  - summaries of an antenna that also sends raw records are no longer counted twice.
- **Console, investigation:**
  - source profiles: timeline, rhythm, port order, ports, everything a source sent,
    patterns, neighbours in its /24, last records;
  - patterns of sources that share a TCP fingerprint (with hints such as masscan-like), a
    payload, a decoy action or a port set, with members, activity and "show these sources";
  - records indexed by source in the history.
- **Console, memory:**
  - 30 days of daily lines per source and per pattern (`memory.db`): days a source came back,
    sources per day of a pattern, first seen;
  - your notes and labels on sources and patterns, with a label filter;
  - activity per source filter (at least / at most so many records);
  - reverse DNS in the profile, checked forward;
  - new patterns: sort, tag and alert;
  - address list of a pattern's members (`ips.txt?pattern=`).
- **Antenna:** HTTP payload records carry the header names in the order and case sent
  (`headers`).
- **Console:** HTTP client patterns built from those header names.
- **Console, investigation tools:** compare two sources or two patterns; network profiles (AS,
  /24 or any CIDR) with activity, ports, subnets and shared patterns; timing grid of a
  pattern's members (together, in turn or independent).

## 0.1.0 — 2026-12-13

First release: a complete sensor for Internet background noise, tested on a 1 GB VPS.

- **Capture:** passive SYN sniffer with a kernel BPF filter (IPv4 and IPv6) on every forwarded
  port.
- **Listeners:** read what clients send on selected ports, never answer; 17 protocols
  recognised (HTTP, TLS with SNI, SSH, SMB, RDP, S7, Modbus, DNP3, MQTT, Redis, MongoDB,
  PostgreSQL, EtherNet/IP, SIP, ADB…); credentials removed by default.
- **Decoys:** OpenCanary in its own container, configuration generated from the port rules,
  log followed across rotations and restarts.
- **Tarpits:** SSH, HTTP, SMTP and raw banners, with limits in total, per source, per
  connection and on bandwidth.
- **Summaries:** one record per source per window; `raw`, `summary` or `both` modes.
- **Archive:** 7-day ring of JSON Lines segments (2 GB cap), crash-safe, numbering resumes.
- **Feed (pull):** `/v1/records`, `/v1/summaries`, `/v1/scanners.txt`, `/v1/status` over TLS
  with mutual TLS or tokens, rate limits and strict validation; certificate script included.
- **Push and replay:** optional HTTPS push from the archive with a saved cursor; `flensburg
  replay` for load tests.
- **Limits:** memory budget checked in CI (about 171 MB peak under load for a 256 MB budget).
- **Containers:** multi-arch images `flensburg` and `flensburg-opencanary`, read-only, minimal
  capabilities.
- **Guides:** VPS, DMZ behind your own firewall (with an OPNsense example), hardening.

Record format: `flensburg/1`.
