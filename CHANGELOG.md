# Changelog

## Unreleased

**Upgrading.** Update the antenna as well as the console: the larger payload limits and
`first_byte_ms` come from the antenna. A configuration that sets `listener.read_limit_bytes` or
`udp.payload_bytes` keeps its own values. `console.db` and `memory.db` are upgraded on start.

- **Antenna, whole payloads:** up to 2048 bytes of a UDP datagram (`udp.payload_bytes`, was 256),
  8192 of a listener payload (`listener.read_limit_bytes`, was 2048) and 4096 characters of a
  shell command (was 300). `truncated` in `payload`, `udp` and `session` records says whether
  something the sender sent is missing.
- **Antenna, more to go by:** `first_byte_ms` (how long a client waits before it sends), the
  Telnet options a client negotiates, the shell's login rule and the login it accepted.
- **Antenna, protocols:** the listener recognises SOCKS4/5, LDAP, MS-SQL, frp, Oracle TNS and
  iSCSI, and TLS behind one stray byte; an frp login is no longer read as EtherNet/IP.

- **Console, Trends tab:** compact daily counts of records and sources by category, verdict,
  interest level, country and AS, kept for `memory.trend_days` (730) and hourly for
  `memory.hour_days` (60), charted from 7 days to 2 years. One chart counts the downloads that
  followed a login into the fake shell, by login.
- **Console, repeated records:** the history keeps the first `history.repeat_keep` (20) identical
  shell sessions or decoy logins of a source in full, then one row an hour for the rest with their
  number, times and logins. Live view, alerts and counters still see every record.
- **Console, campaigns:** droppers group by template even when the server, the port and the
  made-up names rotate; a password few others try ties its sources together; sources with the same
  TCP fingerprint that start within seconds count as launched together. A dossier lists the
  servers the actor points to, oldest first, over the whole long memory.
- **Console, SIP over UDP:** requests are read on any port, with method, extension, `Via` and user
  agent; known tools are named, and scanners group by the shape of what they write.
- **Console, source profile:** source ports of hand-made SYNs and of the system's connections kept
  apart, with NAT recognised; the devices the logins are meant for; logins accepted and refused;
  the wait before sending; tarpit disconnect times; ports by band; and how many times this source
  matched each pattern next to how many sources did.
- **Console, blocked bots:** Status lists the steps where sources repeat without getting further,
  to show what in the sensor is worth improving.
- **Console, declared scanners:** one name per organisation, a flag when a declared scanner's
  network is in Spamhaus DROP, and no IoC or offender points for being listed while it only scans.
- **Console, full scans:** a source that sweeps hundreds of ports gets a marker of its own in the
  live list.
- **Console, restarts:** a marker in the live list, and the counters a source had come back.
- **Console, map:** short fading lines from the source to the antenna replace the moving arcs, which
  left traces behind.

- **Console, fixes:**
  - an ICMP error about the sensor's own reply is no longer taken for a forged source;
  - an address on an IoC list that did nothing aggressive here is *suspicious*, not *unknown*;
  - `services` counts connections, and an RDP connection logged twice counts once;
  - a decoy hit without a login maps to T1595.002, password guessing to T1110.001 only;
  - VNC logins read `password …`, without a user name that never existed;
  - repeated identical sessions no longer raise the interest level each time;
  - malware and warninglist matches no longer overwrite each other;
  - the event dialog keeps its size from tab to tab;
  - an address whose registry and country disagree carries a note.

- **Console, Actors:** a tab that ranks the window's sources by an offender score (harm first —
  exploits, a working shell, downloads, bot families, logins — then breadth, persistence and
  volume, with declared research scanners kept to a fifth). Group them as single addresses, by
  campaign (shared distinctive patterns), by organisation (AS or research scanner), or as the
  tracked actors below. Click one for a dossier: its activity, ATT&CK techniques, what it did,
  the addresses it used and the patterns they share, with *Only these addresses*, *Watch them*,
  *Copy indicators*, *Copy AI prompt* and *Download JSON*. The tab honours the live filters.

- **Console, tracked actors:** name an actor from its dossier (*Track as…*) and the console
  recognises it again on the days after, across restarts: by its addresses, networks and the
  fingerprints you pick (download servers, shell commands, bot variants, wordlists, JA4, HTTP
  and SSH clients, check markers). A new address showing one of them joins on its own, marked
  *auto* and easy to remove; the actor carries a name on every record (⚑), a per-actor alert
  (normal, critical or off) when it comes back or uses new addresses, and a day-by-day history
  kept beyond `history.hours`. Merge, rename or stop tracking from the dossier.

- **Console, AI prompt:** the source profile has an *AI prompt* tab — the record and what the
  console knows about its source as one JSON, ready to paste into an assistant, with a task, the
  context the sensor needs, options to leave out passwords and antenna names, and a language.
  The actor dossier has the same for a whole actor.

- **Antenna + console, backscatter:** with `udp.enabled` and `icmp.enabled` the antenna records
  UDP and ICMP without ever answering, telling its own replies apart from unsolicited ones. The
  console recognises *reflection* (a DNS, NTP, SSDP, memcached… answer nobody asked for: the
  antenna's address is the target of a reflection attack) and a *forged source* (an ICMP error
  about a packet the antenna never sent), colours them on the map and alerts on them.

- **Console, MISP:** reads the MISP warninglists (research scanners, public resolvers,
  sinkholes, VPN exits, data centres) to label sources; and, opt-in (`misp.enabled`), posts
  sightings of the sources it sees to your own MISP, with a tracked actor's name as the source.

- **Console, MITRE ATT&CK:** each source's tags map to ATT&CK techniques, shown in the profile
  and the dossier with links and included in the AI prompt and exports.

- **Console, VNC passwords:** a VNC authentication counts as a login; the console recovers the
  password from the challenge and response — from passwords seen elsewhere and VNC defaults, and
  optionally from a wordlist (`vnc.wordlist_file`, cracked in the background). Recovered
  passwords become grouping credentials. Decoy exchanges read as a table, and OpenCanary log
  types show by name.

- **Console, more grouping:** *Bot variants* (shell sessions grouped by how alike their commands
  are), *Multi-protocol* sources (speaking three or more protocols — a broad scanner, tagged
  `probe:multi-protocol`), and *Check markers* (the made-up applet name a loader echoes, e.g.
  Mirai's `ECCHI`).

- **Console, spectrum and waterfall:** zoom on ports (wheel, drag, presets, double-click to
  reset), pan a zoomed waterfall, choose the row length (1 s to 1 min), and click a column or
  cell to see the records, sources and ports there.

- **Console, reading traffic right:** an HTTP/TLS/SSH/Redis/Mongo probe sent where a login goes
  is recorded as a probe, not a login or a shell session (ATT&CK T1090 for open-proxy `CONNECT`
  tests, T1595 for the rest); the make-believe shell recognises these and `wget`/`tftp` print a
  real BusyBox usage; credentials are accepted only as short, printable text; Spamhaus DROP
  makes a source malicious; rhythm is measured between connections; and the offender score, the
  verdict and the alerts were tuned to cut false positives.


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
