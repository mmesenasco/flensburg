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
  is in at least one IoC list. Yellow: it is not. Grey: a known research scanner (Censys,
  Shodan, Shadowserver…) that no list names. Points grow with the number of events and fade as
  they get older. Click a point to show only that source.
- **Arcs.** When an antenna's position is known, each new record travels from its source to the
  antenna as a curved arc with a bright head and a fading tail, and the antenna rings when it
  arrives. The colour says what the record is: exploit or malware (red), shell commands
  (purple), logins (orange), probes and data (blue), tarpit (teal), research scanners (grey),
  scans (yellow). Records at interest level 2 or more, and watched sources, draw thicker arcs.
  Under a flood, plain scans give way to the rest. The legend in the corner counts the records
  of each kind today (UTC), and so does the ticker of the wall display. With *reduce motion* set
  in the system, arcs are drawn still and fade.
- **Day and night.** The night side of the Earth is shaded, updated every five minutes: scans
  that follow office hours or a botnet that wakes at night show up against it.
- **Spectrum and waterfall.** Destination ports across, time downwards. Low ports get more
  room: 0–1023 take 45% of the width, 1024–9999 30%, the rest 25%. Like on a radio receiver:
  - **zoom** on ports with the mouse wheel (around the pointer), the + and − buttons, or the
    *well-known*, *registered* and *high* presets; **drag** across the spectrum (or Shift+drag
    anywhere) to zoom on a range; **drag** a zoomed waterfall to move along; **double click**
    or *all* for every port. Zoomed in, each port gets its own width and the scale shows round
    numbers and the well-known ports in view;
  - **row length**: 1 s, 2 s (default), 10 s, 30 s or 1 min per waterfall row (*row*, or
    Ctrl + wheel), so the waterfall covers from under three minutes to over an hour; the choice
    is remembered in the browser;
  - **hover** shows the ports under the pointer (with the service name of well-known ones), and
    on the waterfall the time of the row and its records;
  - **click** opens what is there: records, sources and kinds of that column (and that row, on
    the waterfall), the busiest ports and sources (click one to open it), and buttons to filter
    on those ports or zoom around them. Escape closes it.
- **Live list**, newest first, with the antenna's colour on each line and a detail view of every
  record: full `detail`, place, network, IoC lists and score, research scanner, and what Shodan
  InternetDB knows about the source (open ports, tags, known vulnerabilities), looked up only
  when you open it.
- **Top lists** of ports, countries, networks (AS), sources, research scanners and protocols
  seen in data. Click a line to add it to the filters.
- **Alerts** (see below), as a list and as short notices on the map.
- **Status** of each antenna, IoC list, the research scanner list, the geolocation database and
  the history.

Each antenna has its own colour. With more than one antenna, "only sources seen by more than
one" shows who scans all of them.

## What is worth a click

The live list can scroll by at several records a second. Each record carries an interest level,
shown as one to three dots in the second column, and the reasons for it, shown as icons in the
Detail column. Point at the list and it holds still: the bar above it spells out the reasons of
the row under the pointer, and the list catches up as soon as the pointer leaves.

| Icon | Reason | Points |
|---|---|---|
| ★ | the first record ever of this source (once the console has more than a day of memory) | 1 |
| ↺ | back after three days or more | 1 |
| ⚡ | a known exploit; one more point if its CVE is in CISA KEV | 2 (+1) |
| ⌕ | a known probe | 1 |
| 🔑 | tried to log in | 2 |
| ⌨ | typed commands in the shell | 2 |
| ⬇ | tries to download and run a program | 2 |
| 🎯 | a password made for this antenna | 3 |
| ◆ | starts a pattern never seen before (HTTP, TLS, credentials, commands, payload…) | 2 |
| ⛓ | shares a distinctive pattern with three or more sources | 1 |
| 🛠 | a less common tool | 1 |
| ⏳ | stayed a minute or more in a tarpit; two points from ten minutes | 1 (2) |
| ⟳ | back in a tarpit for the third time or more within an hour | 1 |

A declared research scanner's SYN loses two points. One or two points make level 1, three or
four level 2, five or more level 3. The levels are a reading aid, not a verdict.

- **Dim noise** (on by default) greys out records of no interest from research scanners and
  plain SYNs.
- **Group repeats** shows one row per source with how many records and ports it has in the
  window, the highest level reached and all its reasons.
- When nothing else stands out, the Detail column shows the tool and, for SYNs, which port of
  this source this is ("port #12" for a sweep in progress).
- The **Highlights** tab lists only the records at or above a chosen level, newest first, each
  with a sentence of reasons. Click one to open the source.

## Malware families

Some remote-access trojans have a protocol distinctive enough to name from the first packet,
without contacting anything:

- **Gh0st RAT** and its variants: a 5-byte variant tag, the lengths, then a zlib stream. The tag
  is kept as the variant's signature and the body is decompressed (a short piece) to read the
  login.
- **njRAT / Bladabindi:** fields joined by `ll|'|'|`, several base64-encoded.

A match is a `family:` tag with the evidence, like the families read from shell commands.

## Shell: harder to tell from a real device

The make-believe shell answers the checks a careful bot runs before it downloads anything, so it
keeps playing along:

- **`cat /proc/self/cmdline`** and the other `/proc` reads a loader uses (relative paths are
  resolved against the current directory, so `cd /proc/; cat self/cmdline` works).
- **`/bin/busybox <WORD>`** answers `<WORD>: applet not found`, as a real BusyBox does.
- **`&&` and `||`** behave as in a shell: `cat /proc/self/exe || cat /proc/self/exe` answers
  once, and `wget … -O .y && ls .y && echo __UP1__` reaches the marker the bot waits for.
- **Logins split by telnet negotiation.** Bots that send `IAC` and `DONT ECHO` in separate
  pieces used to leave `\xfe\x01` at the start of the user name, so right factory passwords
  were refused; they now get in.
- **Binaries written with `echo -ne`.** When a bot writes an ELF byte by byte (for devices with
  no `wget` or `tftp`), the console reconstructs the file and shows its size and **SHA-256**,
  with a VirusTotal link — even though nothing was downloaded and nothing is ever run. The hash
  is in the `session` record (`elf`).

## Client fingerprints

Besides the payload dissection, the console keeps what a client reveals about the tool behind
it, as *Client* patterns and "Client says" in a profile:

- **SSH:** the version line (`SSH-2.0-Go`, `libssh2`, `paramiko`...) and **HASSH**, the
  fingerprint of the client's key-exchange offer. HASSH changes less than the version line, which
  a tool can set to anything. The tarpit keeps the client's opening (the version line and the
  key-exchange packet, up to 2 KB) so even a source that only knocks on the SSH tarpit is
  fingerprinted; nothing after it is kept, as that could be a password.
- **TLS (JA4):** the JA4 fingerprint, from a listener payload or from a TLS hello sent into a
  tarpit. Fingerprints of common libraries (Go's default, curl, Python) are marked *common
  client*: they say the language, not which program, so they do not raise the interest level or
  link sources the way a rare fingerprint does.
- **RDP and MSSQL:** the requested protocols and the client's application and host names (see
  "Reading decoy records right").
- **VNC:** the protocol version the client asked for.
- **iSCSI and Oracle:** the initiator name (IQN) of an iSCSI login, and the program, host and user
  an Oracle client puts in its TNS connect string.
- **Wait before sending:** how long the client stays silent after the handshake (`first_byte_ms`
  from the antenna). Some scanners let the server speak first for a fixed time; the profile shows
  the median from one second up, and whether it is always about the same.

**Protocol on the wrong port.** When a listener receives a protocol its port does not expect
(Modbus on 8443, HTTP on 502...), the record is marked `proto@port` and tagged
`probe:wrong-port-…`. It is the mark of a scanner that tries every protocol on every port, as
Modat and Driftnet do.

## Reading decoy records right

Decoys log what a client sends where they expect a user name and a password. The console reads
those fields before counting them as logins:

- **Telnet negotiation** a client sends before typing (`IAC DO ECHO`…) is removed, so
  `\xfe\x01root` and `root` are one user name.
- **Probes for another service** are not logins: an HTTP request, a TLS or SSH greeting, an RPC
  portmapper call, an RDP or SMB request, a SOCKS proxy test, `DmdT…`, `Hello, world` or other
  binary data sent to a decoy become a probe (`probe:wrong-port-http`, `probe:open-proxy`…).
  The same rule applies to the make-believe shell: when the first line is another protocol — an
  HTTP request (often `CONNECT host:443`, an **open-proxy test** against `icanhazip.com`), an SSH
  or TLS greeting, or a Redis command — the shell records it and hangs up instead of running the
  login, and the console tags it as the matching probe (`probe:open-proxy-http` → ATT&CK T1090,
  `probe:wrong-port-redis`, `probe:wrong-port-mongo`, …). Credentials are only accepted as short
  (≤64), printable text.
- **RDP** sends no user name before the encrypted part: what OpenCanary logs is the `mstshash`
  cookie of the connection request, which Microsoft's client cuts at 9 characters
  (`Administr`). It shows as what the client says about itself, with the protocols it requests,
  and makes *Client* patterns, not logins. The same goes for the client library, application
  and host names of an MSSQL login.
- **VNC** sends no user name, and its password only as the answer to a random challenge.
  OpenCanary names the password when it is in its short list; for the others the console tries
  the passwords bots used on the other decoys and the shell (the last 400) and a few usual VNC
  ones, and shows the one that matches as *recovered*. VNC reads only the first eight
  characters, so a recovered password is those eight. At most 30 attempts per source and hour
  are tried; the rest count as logins with the password not recorded. VNC uses only the first
  eight characters of a password, so longer ones show as those eight (`administ`). Either way a VNC
  authentication is a login: the source gets `activity:login` and its verdict.

  **An optional wordlist** recovers more. Point `vnc.wordlist_file` at a password list (one per
  line) and the console tries it, in the background and off the event loop, on every VNC attempt
  whose built-in crack missed. A recovered password is attached to the source (so it shows in
  its credentials and groups it with others that tried the same one) and learned, so the next
  time it is found inline. The list is deduplicated on the first eight characters (VNC ignores
  the rest), capped at `vnc.wordlist_max` (20000 by default — about 15 MB and well within a
  Raspberry Pi's budget; larger lists give little more, since VNC passwords are short), and each
  source gets at most `vnc.cracks_per_source_hour` (60) wordlist cracks an hour. It needs the
  optional `cryptography` package, which the console image includes; without it the wordlist is
  skipped and *Status* says so. Recovering the words a bot tried is a stronger way to group its
  sources than the TCP fingerprint alone. Nothing is sent anywhere: the challenge and response
  are what the bot sent to the decoy.
- **OpenCanary log types** show by name (*login attempt*, *connection*) instead of their
  numbers (4002, 14001).
- **Missing values** stay missing: an MSSQL Windows login, which sends no user name, is not
  counted as an empty one.
- **Connections, not lines.** A decoy writes a line for each step of a login and a tarpit one
  when a client comes and one when it goes. Records after the first one of a connection (same
  antenna, source address and port, destination port, within ten minutes) carry `rep`; a
  profile counts *connections* beside records, and *One line per connection* in Record kinds
  hides the repeats (also in exports).

## Investigating

The console keeps, for the last `history.hours`, what every source did and which sources behave
alike. Two places show it.

**Source profile.** Click a point on the map, a line in the live list or a member of a pattern.
The profile is split in tabs:

| Tab | What it holds |
|---|---|
A source's **connections** count completed connections, with a tarpit's enter and exit counted
as one visit; SYNs and repeats are not connections, so this number is smaller than *records*
(which counts every SYN, decoy log line, summary and repeat). The **rhythm** is measured between
connections, not between all records, so the gap between a SYN and the decoy it opens does not
read as the source's cadence.

| Overview | the record you clicked and why it stands out, the bot family and techniques, the key facts, "What this means" |
| Activity | timeline, the last weeks, ports, last records |
| Content | shell sessions with a replay, exploits and where payloads point, logins, protocol dissection, what it did on the decoys (a table, alike exchanges counted once with ×N), payloads |
| Relations | patterns, the most similar sources, the same /24, the shared-infrastructure graph |
| Network | routing facts (RIPEstat), on request |
| Look it up | links to other services, Shodan InternetDB |
| Notes | your label and note |
| AI prompt | the record and the source as JSON, ready to paste into an AI assistant |

- **Bot family and techniques.** Rules written by hand from well-documented habits, matched on
  the commands of shell sessions and payloads: the Mirai, Gafgyt, Mozi, Hajime, Kaiten
  families and cryptominers, and techniques such as multi-architecture droppers, binaries
  written to a file with `echo -ne` (a short hex `echo` with no file, like Mirai's `ECCHI`
  marker, is a liveness check, not a loader, and is not flagged), reading a system binary's
  header or `/proc/cpuinfo` to learn the CPU (`arch-probe`, ATT&CK T1082), planted SSH keys,
  wiped history and killed rivals. Each comes with
  the piece of text that matched. They are tags (`family:…`, `technique:…`) like the others,
  and a family adds a point to the interest level (🧬).
- **Replay.** A shell session plays again in a small terminal, with the real pauses between
  commands (at most four seconds each, faster with ×4 and ×16) and what the shell answered.
  Older antennas do not send the timing; then each line takes half a second.
- **Common patterns.** A pattern shared by at least 50 sources and 15% of all of them (the
  stock Linux TCP stack, for example) describes the Internet rather than this source: it is
  marked *common*, greyed and listed last.
- **Most similar sources.** The ten sources closest to this one by ports, patterns, tags, TCP
  fingerprint and network, with the reasons. Useful when a source belongs to no pattern.
- **Shared infrastructure.** A graph of the download servers (squares) and command scripts
  (diamonds) this source shares with others, two steps out, up to 80 nodes. Click a source to
  open it, a server or script to open its pattern. Nothing is contacted.

The tabs show:

- **Activity:**
  - when the source was first and last seen, and for how long;
  - a timeline of its records, with listed ones in red and a white tick where it sent data;
  - its **rhythm**: the median time between records and how regular it is. "Regular" usually
    means a script on a timer;
  - the **order** in which it walked the ports: ascending or descending sweep, or random.
- **Ports** it touched, with counts, and how long the tarpits held it.
- **What it sent:** every distinct payload and decoy action (user names included), with
  counts.
- **Patterns it belongs to**, and how many other sources share each one.
- **Servers of its campaign:** for a source that sent a download command, every server the same
  command pointed to, from any source, oldest first, over the whole long memory. The command is
  compared without addresses and made-up names, so a campaign that changes server stays one.
- **Launched together:** other sources that showed up for the first time within two seconds of this
  one, go for the same port or ports, and share at least two of: the network (AS or /16), an
  uncommon TCP fingerprint, the same tool, a regular rhythm of similar pace, keeping at it for days
  on end. Up to five seconds apart, three are needed. Most likely one operator started them;
  *Actors → Campaigns* groups them too. First sightings come from the long memory, so a restart
  does not make unrelated sources look simultaneous.
- **Coming back with a known login:** shell sessions that go straight in with a login that had
  already worked for the same source, against those still looking for one. Most of a Mirai
  source's sessions are the first kind: its loader returns to install the program.
- **Mixed TTL:** the source's own connections arrive with more than one TTL. Several devices behind
  one address do that, and so does a route that changes.
- **Neighbours:** other sources in the same /24 (IPv6: /48), and how many share its AS.
- Shodan InternetDB, the badges (place, AS, IoC lists and score, research scanner, antennas),
  and its last 100 records.

**Long memory.** Besides the full records of the last `history.hours`, the console keeps one
line per source per day and one per pattern per day for `memory.days` (30), in its own database
(`memory.db`, at most `memory.max_mb`). The profile shows on which days a source came back and
what it did each day; a pattern shows how many sources it had each day and when it was first
seen. Pattern members show on how many days they were seen.

**Long-term trends.** Alongside those per-source rows, the console keeps compact daily counts —
records and unique sources, broken down by category, verdict, interest level, known service port
and the top countries and ASNs — for `memory.trend_days` (730). These are only counts, a few MB a year, so
they outlive the heavier per-source rows, which stay at `memory.days`. Hourly counts are kept
for `memory.hour_days` (60) for medium-term detail, then rolled into the daily figures. The
**Trends** tab charts them over the last day, week, month, three months, year or two years: by hour
up to a week, by day up to three months, by week beyond. On top are the totals of the period and how
they changed from the period before, when that one was counted whole; the point still running is
left out of the comparison. Then come the records, the sources, the categories, the known service
ports, the verdicts, the interest levels, and the busiest countries and ASNs. *Wide view* lays the
charts over the map, two by two. One more chart counts the sessions that got into the fake shell and
then sent a download command, by the login that let them in (the 20 busiest a day are kept): it
shows which factory passwords the bots are living off, and when that changes. Charts start where
the data starts, and a chart added by an update says since when it counts. The series are served at `/api/timeline`.

**Your notes and labels.** Every source and every pattern can have a label (up to 40
characters, for example "telnet botnet") and a note. Labels show in the live list, on the map
and in patterns, and *Your labels* filters on them (any labelled source, none, or one label).
Notes are kept on the console, so they outlive the history.

**Reverse DNS.** The profile shows the PTR name of the source and whether it resolves back to
the same address (✓). Anyone can set a PTR name, so only a confirmed one means much. The
console asks its own resolver, only when a profile opens; `lookup.rdns: false` switches it off.

**Comparing.** *Pin to compare* in a profile, then open another profile and *Compare with…*:
the two sources side by side, with what they share (ports, patterns, TCP fingerprint, network,
country, days seen, time active together). Patterns compare the same way (*Pin to compare* in a
pattern, then *Compare with pinned* in another): sources in both, countries in common, and how
closely their activity moves together.

**Networks.** *This /24* and *This network (AS)* in a profile, a line of *Top → Networks*, or a
subnet in a network open the profile of a whole network: sources, records, lists, countries,
activity by hour and per day, ports, subnets, the patterns its sources share, and *Show these
sources*.

**Timing.** *Timing of members* in a pattern draws its 40 busiest members, one row each, a tick
per record, and says whether they started together, one after another at a steady pace, or
independently: a botnet on command, a rotation of addresses, or unrelated sources with the same
tool.

**Patterns** (side panel). Sources grouped by what they have in common, largest first. Choose what
they share from the menu; *Curious* mixes all kinds:

| Pattern | Sources that share |
|---|---|
| TCP | the TCP fingerprint of their SYN packets: initial TTL, window and TCP options |
| HTTP client | the header names of their HTTP requests, in the order and case sent (needs an antenna that records them) |
| Payload | the same HTTP request (method, path, user agent), TLS hello (SNI, ALPN), SSH banner, or the same first bytes |
| Decoy | the same OpenCanary module and event, with the user name tried |
| Port set | exactly the same set of destination ports (2 to 32 ports) |

Click a pattern to see:

- its countries and networks;
- its activity in ten-minute steps;
- its members, each opening its profile;
- *Show these sources*, which narrows the map, the waterfall and the lists to the members.

*Newest* orders patterns by when they were first seen; a *new* tag marks those first seen in
the last `memory.new_hours` (24), once the memory goes back further than that. An alert fires
when a new pattern reaches `memory.new_pattern_alert` (10) sources. *Copy address list URL*
gives `/api/export/ips.txt?pattern=<id>`, the members of a pattern, for a firewall alias.

A botnet usually shows up as many sources with one port set, one payload and the same TCP
fingerprint. A campaign shows up as a burst in the activity of one pattern.

The HTTP client pattern groups requests by how they are written rather than by what they claim:
two tools can send the same user agent, but libraries put their headers in a fixed order and
case. A request with all names in lower case, or without a Host header, is usually a custom
tool.

The TCP fingerprint comes with a hint, read from the fields:

| Hint | When |
|---|---|
| masscan-like | window 1024 and no TCP options |
| nmap SYN scan-like | window 1024 and only an MSS option |
| crafted packet | no TCP options at all: a scanner that builds its own packets |
| Linux/Unix, Windows, network device stack | options from a real operating system, told apart by the initial TTL (64, 128, 255) |

These are hints, not verdicts: tools can be set to look like anything, and TTLs depend on the
path.

## Actors

The live list is about records; an investigation is about *who*. The **Actors** tab ranks the
sources of the chosen window three ways:

| Grouping | What an actor is |
|---|---|
| Addresses | each address on its own |
| Campaigns | addresses tied by the distinctive patterns they share: two of them, or one that names an actor by itself (the same download server, shell commands, bot variant or wordlist opening) |
| Organisations | the network (AS) that sends, or the research scanner that declares itself |

Each row shows the verdict, the **offender score** with a bar, records, the days it was seen in
the long memory, what it did (exploits, families, shell, logins) and its MITRE ATT&CK techniques.
*Show* keeps malicious and suspicious actors (the default), all of them, or those **back on
several days**.

**Offender score.** Written by hand, explained in each dossier: exploits 10 each (up to three),
a bot family 8, a shell or a download 8, logins 3 plus a point for every five passwords,
techniques 3, probes 1; then breadth (square root of the ports), volume (log of the records),
IoC lists 2, hours active and days seen, each with a ceiling. A declared research scanner keeps
a fifth of it unless it did something aggressive. In a group, the busiest address counts in
full and the others half: ten addresses doing the same thing are one actor with more reach.

**Dossier.** Click an actor:

- at a glance: addresses, records, kinds, first and last seen, days seen, antennas, networks;
- activity per hour in the window and day by day in the long memory;
- tactics and techniques (ATT&CK), ordered by tactic, with how many of its addresses used each;
- why the score: the points by part;
- what it did: tags with how many addresses, exploits, shell commands and bot variants, servers
  named in its payloads (never contacted), logins, ports;
- the addresses it used, with network, verdict, score, records, days and techniques; click one
  for its profile;
- the patterns they share (with how many sources share them in all) and where they are.

Buttons: *Only these addresses* filters the map and lists to them; *Watch them* adds them (up to
50) to the watchlist; *Copy indicators* gives the addresses, servers and techniques as text;
*Copy AI prompt* gives the dossier as JSON for an AI assistant; *Download JSON* saves the whole
dossier.

### Tracked actors

**Servers it points to.** The dossier lists every download server the actor's addresses named, oldest
first: when it was first and last named by any source, how many of the actor's addresses point to
it, how many sources named it on its busiest day, and a bar for its time in use. It covers the
whole long memory (`memory.days`), so a campaign that changes server every day or two shows as a
sequence rather than one server at a time. Servers are read from the payloads and never contacted.

*Track as…* in a dossier gives the actor a name, so that the console recognises it again on the
days after, across restarts and beyond `history.hours`. It saves:

- its addresses, and the networks you add (up to /16 for IPv4, /32 for IPv6);
- the **fingerprints** you tick among the patterns its addresses share. Only kinds that say who
  sent something can anchor an actor: download servers, shell commands and bot variants,
  wordlist openings, TLS (JA4) and HTTP clients, what clients say about themselves (SSH
  version and HASSH, RDP cookie). TCP fingerprints, port sets, exploits and single logins are
  shared by strangers and cannot. The suggested ones are mostly this actor's.

From then on, a record from one of its addresses or networks, or that shows one of its
fingerprints, carries the actor's name (⚑ in the live list, a badge in the profile, `ac` in the
record). A new address joins on the spot, marked *auto* (or *network*), gets interest level 2,
and can be removed in one click if the match was wrong. Records of a tracked actor always get
at least one dot.

**Alerts**, per actor: *normal* (the default) when it comes back after a day of silence or uses
new addresses, at most one an hour; *critical*, the same with sound, desktop notification and
webhooks; *off*.

*Actors → Tracked* lists them, most recently seen first, with new addresses in the last 24
hours and the last seven days. The dossier of a tracked actor adds its name, note and alert
setting, its history day by day (kept as long as the actor), what recognises it and its
addresses with how each joined; it can be renamed, merged into another, or no longer tracked.
With MISP sightings on, the actor's name goes in the sighting's `source`. Everything is kept in
`console.db`; nothing leaves the console.

## What this means

The source profile opens with a short explanation of what the console found, so that a
colour or a badge does not have to be taken on faith:

- **Research scanners.** Who the organisation is, from two sources:
  - what the OpenFilters collection says about it (site, reverse DNS names, user agents,
    notes), read from the same archive the console already downloads;
  - for the best-known ones, a line of our own on what kind of organisation it is: device
    search engine, attack-surface product, research, non-profit notification, threat
    intelligence, security ratings.

  Where nothing reliable is known, only the collection's own lines are shown.
- **Why it is red.** What each IoC list means. IPsum also gives how many blocklists name the
  address. An address can be both listed and a declared research scanner: busy scanners
  often end up in blocklists for their volume alone. The explanation says so, unless the
  source also sent known exploits or logins.
- **Cloud and Tor.** A rented server of a cloud provider, or a Tor exit relay.
- **The TCP hint, known exploits in KEV, "download and run", wordlists, and each record
  kind**, in a sentence each.

## Shell sessions

Antennas with the `shell` handler (a make-believe BusyBox behind Telnet) send `session` records.
The profile shows the last sessions of a source:
- the login it used and whether it got in;
- each command it typed;
- the addresses it wanted to download from, which are never fetched.

The same addresses feed *Points to* and its URLhaus checks. *Commands* in Patterns groups sources
by the first commands of their sessions, normalised: addresses, URLs, bytes written with `echo`
and the made-up applet names of BusyBox checks are taken out. Bots of one family then share a
pattern even when each downloads from its own server. Sessions also add the `activity:shell` tag
and, for bots that check BusyBox with a made-up applet name, `tool:busybox-bot`.

## Verdicts and tags

Each record gets tags, in the spirit of GreyNoise's classification. The rules are written by
hand in `console/tags.py`:

| Family | From | Examples |
|---|---|---|
| tool | TCP fingerprint, HTTP user agent, SSH client banner | `tool:masscan-like`, `tool:zgrab`, `tool:nuclei`, `tool:python`, `tool:go-ssh` |
| exploit / probe | the known exploits and probes | `exploit:huawei-hg532`, `probe:env-hunt` |
| activity | what it did | `activity:login`, `activity:dropper`, `activity:tarpit`, `activity:payload` |
| actor | declared research scanners | `actor:censys` |
| network | where it comes from | `network:tor`, `network:cloud:aws`, `network:drop` |

Tool tags are hints: a user agent is easy to forge.

Each source then gets a verdict:

| Verdict | Meaning |
|---|---|
| benign | a declared research scanner that only looked |
| suspicious | a declared research scanner that did something aggressive |
| malicious | anything else that did something aggressive: a known exploit, logins, a download-and-run, or a source in a Spamhaus DROP network |
| unknown | the rest, mostly scanning |

Being in an IoC list is weighed but does not by itself set the verdict, because the big lists
(IPsum and the like) are noisy and name most scanners. The one exception is **Spamhaus DROP**
(`network:drop`): it lists whole networks that are hijacked or run by criminals and meant to be
dropped entirely, so a source in one is malicious.

The profile shows the verdict and the tags; a tag opens the filter on it. *Verdict and tags* in
the filters (`vd=`, `tag=`) works on whole sources over the window: `tag=tool` matches every
tool, `tag=tool:zgrab` only ZGrab. *Top* lists the tags by number of sources.

**Trends.** The long memory counts the sources per tag per day. *Analysis → Trends* shows the
last days of each tag. A tag stands out when today it has at least 5 sources and three times its
usual number (the median of the days before, counted only over days the memory has). That
raises an alert, once a day per tag; switch it off with `memory.trend_alert: false`. A tag with
no sources on any of the days before is marked *new* instead (usually a new feature of the
console, or a scanner that just got a name) and raises no alert.

## What the protocol says

Listeners keep the first bytes a client sends. For the protocols below, the console reads
them and shows the fields in the source profile, under *What the protocol says*, with a
sentence on what they usually mean:

| Protocol | What is shown |
|---|---|
| TLS (any port) | version, server name asked for (SNI), ALPN, number of cipher suites and extensions, and the JA4 fingerprint |
| RDP | the user name in the `mstshash` cookie, and the security protocols asked for |
| SMB | the dialects offered; SMB1 alone points to old tools and worms of the EternalBlue era |
| MQTT | version, client id, user and password |
| Redis | the commands, flagging replication attacks and `CONFIG SET dir` tricks |
| Docker Engine API | the request, image, command, privileged mode and host mounts |
| SSH | the client's version string |

User names from RDP and user names and passwords from MQTT join the *Logins*. Parsing never
answers the client and stops at the first byte that does not fit.

**JA4.** The TLS ClientHello gives a JA4 fingerprint (FoxIO's JA4, TLS client fingerprinting,
BSD 3-Clause; implemented here from the published specification). Clients built with the same
library and options share it. *TLS* in Patterns groups sources by JA4. Only JA4 itself is used:
the rest of the JA4+ family has a different, non-commercial licence.

**Hops and source ports.** The TTL left in each SYN says roughly how many routers the packet
crossed. The profile compares that with the distance between the antenna and where the address
is placed. Very few hops for thousands of kilometres means the location is wrong (anycast, a VPN
exit, an address moved to another country) or the packets are forged. Hop counts that jump
between packets mean several machines behind one address. How a source picks its source ports
tells the tool:
- the same port for every SYN: masscan-like;
- ports spread over the whole range: zmap-like;
- ports going up one after another, or inside the Linux or Windows ranges: connections opened
  through the operating system.

**Services and connections.** `services` in a profile counts connections, not records: a decoy may
log several lines for one login. Its total can be lower than `connections`, which also counts the
ones where nothing was sent.

A source can have two habits at once: the SYNs its scanner writes by hand, and the connections its
operating system opens afterwards. The profile and the AI prompt keep them apart.

**Declared scanners and the IoC score.** Lists such as ipsum name research scanners for the volume
of their scanning. While a declared scanner only scans, the listing is shown but gives no score
(`sl` in the record instead of `sc`); an exploit, a login or a shell session brings the score back.

**Curious.** In Patterns, *Curious* lists what showed up for the first time in the window and
is shared by three sources at most. It covers exploits, download servers, payloads, TLS and HTTP
clients, wordlists and decoy actions, rarest first. "First time" comes from the long memory,
so the list gets better as the memory grows; nothing older than the memory is called new.

## UDP, ICMP and backscatter

With `udp.enabled` and `icmp.enabled` on the antenna, the console reads two more kinds of
record. Most are scans: a DNS, SSDP, NTP or memcached probe, a ping. The rest is *backscatter*,
answers to packets the antenna never sent (the antenna leaves out answers to its own traffic):

- **Reflection.** A DNS, NTP, SSDP, memcached, CLDAP, SNMP, CharGen or similar *response*
  nobody here asked for. Someone sent requests to that server with the antenna's address as the
  source, to flood it with the answers: the antenna is the target of a reflection attack, or one
  of many addresses in a "carpet bombing". The source of the record is the reflector, an
  innocent misconfigured server, not the attacker. Tag `activity:reflection`.
- **Forged source.** An ICMP error (unreachable, time exceeded…) that quotes a packet "from"
  the antenna to a third party. Someone uses the antenna's address as a forged source, often in a
  SYN flood against that third party, whose network complains back here. Tag
  `activity:spoofed-source`; the record names the third party and its port.

**SIP over UDP.** A SIP request is read on any port, since exchanges listen on many: method, the
URI and extension asked for, `Via`, `From`, `To`, `Contact`, Call-ID and user agent. An `INVITE`
from a stranger tries to place a call, a `REGISTER` to sign in as an extension, and `OPTIONS`
looks for exchanges; each has its own probe tag, and known tools (SIPVicious, sipcli, sipsak) are
named. The user agent, the shape of the branch and of the Call-ID, and the order of the headers
make a *Client* pattern that groups scanners using the same tool. A request that arrived cut gets
no such pattern: raise `udp.payload_bytes` on the antenna.

Reflection and forged sources raise the record to interest level 2 (↩) and colour its arc pink on the map, and an alert
says so when reflectors of one service (or forged packets towards several hosts) reach
`alerts.backscatter_min_sources` (3) in five minutes, once an hour per service. Their
sources are never counted as attackers: they get no malicious verdict and no MISP sighting.

## MITRE ATT&CK®

Each record's tags map to MITRE ATT&CK techniques (`att` in the record), and the profile lists
the techniques of the source with links to attack.mitre.org. The mapping is written by hand and
kept to what the record shows from outside: scanning (T1595), password guessing (T1110.001),
exploits of public-facing applications (T1190), downloads (T1105), the Unix shell (T1059.004),
planted SSH keys (T1098.004), cleared history (T1070.003), miners (T1496), botnet families
(T1584.005), Tor (T1090.003); backscatter maps to the denial-of-service techniques it reveals
(T1498.001, T1498.002), which describe an attack on this address. The *AI prompt* and the exports
carry them.

ATT&CK® is a registered trademark of The MITRE Corporation. © The MITRE Corporation. This work
is reproduced and distributed with the permission of The MITRE Corporation.

## Bot variants

The *Shell commands* pattern joins sessions whose first commands are identical once addresses,
URLs and random names are taken out. Bots of one family differ in small ways (another folder,
one more `cd`, two commands swapped), so the console also groups sessions by how alike they are:
each session becomes the set of its three-word runs, and joins the variant it resembles most
when at least half of them are shared (Jaccard similarity 0.5). A variant becomes a pattern,
*Bot variant*, once it holds two different command sequences. Patterns → *Bot variants* lists
them; they count as distinctive patterns for the interest level and for campaigns.

## Multi-protocol sources and check markers

Two more grouping patterns come from what a source does, not where it comes from:

- **Multi-protocol.** A source that speaks three or more different application protocols — TLS,
  HTTP, Redis, MongoDB, SSH and so on, whether to the right port or the wrong one — is a broad
  scanner or fingerprinter (Censys, Modat, Driftnet) rather than one exploit. Its records get the
  tag `probe:multi-protocol` (ATT&CK T1595.002), and sources that spoke the **same set** of
  protocols join one *Multi-protocol* pattern. Patterns → *Multi-protocol* lists them.
- **Check markers.** A loader checks it reached a real shell by echoing a made-up applet name
  and reading it back — Mirai's `ECCHI`, a variant's `YTVJEG`. That name is specific to one
  malware build, so sources using the same marker join a *Check marker* pattern and can anchor a
  tracked actor. Patterns → *Markers*.

## Sightings to MISP

If you run [MISP](https://www.misp-project.org/), the console can tell it which of the
indicators it already has are active: every `misp.interval_s` (5 minutes) it sends the
addresses of sources whose records reached `misp.min_level` (2) or carry a malicious tag, in one
`POST /sightings/add` call. MISP records a sighting only on attributes it already has, so
nothing new is published; declared research scanners and backscatter are left out, and an
address gets at most one sighting every `misp.repeat_h` hours. A MISP user with the *Sighter*
role is enough:

```yaml
misp:
  enabled: true
  url: https://misp.lan
  key_file: /run/secrets/misp_key
  # ca_file: /run/secrets/misp_ca.pem   # for a private certificate authority
```

The console makes the call, from inside your network; the antenna never does. *Status* shows
how many sightings went out and the last error.

## Asking an AI assistant

The *AI prompt* tab of a profile holds one JSON with the record you clicked, what the console
knows about the source (network, verdict, tags with their meaning, ports, patterns, logins,
rhythm) and, if you want, its last 25 records. It opens with a task and the context an assistant
needs to read the data right: the sensor exposes no real service, logins are what scanners
tried, nothing named in a payload was fetched. Choose what to ask for (an explanation of the
record, an assessment of the source, defences and detection rules, indicators to share) and the
answer's language. Passwords can be left out, and antenna names are hidden by default. Patterns
shared by most of the Internet are left out.

Nothing is sent from the console: *Copy* puts the JSON on the clipboard and you choose where to
paste it.

## Looking further

**Elsewhere.** Under the profile's title are links to the same address in other services:
AbuseIPDB, GreyNoise, Shodan, Censys, VirusTotal, OTX, ThreatFox, RIPEstat and bgp.tools, and
SANS ISC pages for its three busiest ports. The network view links to bgp.tools, Hurricane
Electric, RIPEstat and PeeringDB. These are plain links: the console sends nothing to those
services, and opening one is the reader's choice.

**Routing.** The *Routing* button asks RIPEstat (RIPE NCC, free, no key) about the address:
- the announced prefix and its origin network;
- since when it has been announced, and how many RIPE RIS peers see it;
- RPKI validity;
- the abuse contact.

When part of RIPEstat's answer fails (its abuse-contact finder answers HTTP 500 at times), the
rest is shown and the missing part is named; the partial answer is not cached.

The profile points out four cases:
- an address that is not announced at all: forged, or withdrawn space;
- a prefix that appeared less than 30 days ago: fresh space, often used for short campaigns;
- an RPKI-invalid origin: a misconfiguration, or a hijack;
- several origins for the same prefix.

Switch it off with `lookup.ripestat: false`.

**Report.** *Report…* prepares a message to the network's abuse contact, filled in from what
the console saw:
- period and ports;
- known exploits;
- logins;
- download servers;
- ten sample records.

It is a draft to read and edit. The console sends nothing; *Open in mail* hands it to the
mail program.

**CyberChef.** Payloads in the profile (*What it sent*, *What the protocol says*) have a
*CyberChef* link that opens the recorded bytes in CyberChef (GCHQ, Apache-2.0), already
decoded, for hex dumps, strings, decompression and the rest. The bytes travel in the part
of the address after `#`, which browsers do not send to the server: CyberChef works on them
inside the browser. `web.cyberchef_url` points to the public site by default; set it to
your own copy, or to an empty string to remove the link.

**Mirror.** In *Status*, *Mirror* shows how the Internet sees each antenna. The console:
- asks Shodan InternetDB what it knows about the antenna's address;
- compares that with the services the antenna reports (listeners, tarpits, decoys, the feed
  port) and with the console's own IoC lists.

It points out:
- exposed ports the search engines have not seen yet;
- ports they see that the antenna does not expose, such as an administration SSH port;
- a "honeypot" tag, which makes some tools skip the address;
- the antenna's address appearing in a blocklist.

The check runs on request and is kept for six hours. Antennas older than this version do not
report their services, so only the search engine's side is shown for them.

**EPSS.** For the CVEs of the known exploits, the console downloads FIRST's EPSS scores once a
day: the estimated probability that a vulnerability is exploited in the next 30 days. They
appear next to the exploits in profiles and in *Analysis → Exploits and KEV*, with links to
NVD. Switch them off with `intel.epss: false`.

## Kinds of network

| Source | What | Refreshed |
|---|---|---|
| AWS, Google Cloud, Oracle Cloud, DigitalOcean, Akamai Linode | the address ranges each provider publishes; records get the provider and region (`cl`) | daily |
| Tor Project | the exit relays (`tor`) | every 3 hours |

Choose the providers with `intel.cloud` (an empty list switches them off) and switch the Tor
list off with `intel.tor: false`. Azure publishes its ranges only through a download page whose
address changes every week, so it is not included. The *Kind of network* filter shows only cloud
addresses, no cloud addresses, or only Tor exits.

**URLhaus.** With a free abuse.ch Auth-Key in `lookup.urlhaus_key_file`, the profile checks the
servers named in payloads (*Where its payloads point*) against abuse.ch URLhaus. It shows how
many malware URLs URLhaus knows on that host, how many are still online, and the families or
tags. Checks happen only when a profile is opened, at most six per profile, cached for six
hours.

## Reading payloads

**Where a payload points.** Many exploits ask the target to download and run a program:
`wget http://…/bins.sh; chmod +x …`. The console reads the URLs and addresses out of what the
antenna recorded (the bytes, the HTTP path, decoy log data) and shows them in the source
profile, marked *download and run* when the payload holds a download or shell command. Private
addresses, XML namespaces and the Host header sent to the antenna itself are left out. Nothing
is fetched or contacted: the console only reads.

**Known exploits.** A short, hand-written list of well-known exploit and probe patterns names
what a payload looks like: Huawei HG532 (CVE-2017-17215), Realtek UPnP, GPON routers,
ThinkPHP, PHPUnit, the Apache 2.4.49 traversal, Log4Shell (including the `${lower:j}` disguises),
Spring4Shell, F5, Citrix, FortiOS, Pulse and Ivanti VPNs, Cisco IOS XE, Hikvision, D-Link,
Docker and ADB on open ports, and probes for `.env` files, `.git`, phpMyAdmin and WordPress
logins. The list is in `console/intel.py`; each entry has an id, a name, its CVEs and the
paths or text that identify it. A match is a hint that the request *looks like* that exploit,
not proof that it would work. The live list shows the name; *Known exploit* in Patterns groups
sources by exploit and *Points to* groups them by the server their payloads name, which is often
the quickest way to see one botnet behind many addresses.

**CISA KEV.** The console downloads the CISA catalogue of Known Exploited Vulnerabilities (public
domain) once a day. An exploit whose CVE is in the catalogue is shown in red with *KEV*; the
profile lists each CVE with the date CISA added it. Switch it off with `intel.kev: false`.
`/api/exploits` returns the list with what the catalogue says about each CVE.

**Logins.** Decoys and listeners see the usernames and passwords scanners try: dictionaries
of default passwords, almost never anyone's real account. An antenna keeps them only with
`capture_credentials: true` (under `listener`, `opencanary` and `shell`); otherwise they are
replaced by `[redacted]` before they leave the sensor and the console shows *(not recorded)*.
The console reads them from decoy logs (SSH, Telnet, FTP, HTTP, MySQL and the other OpenCanary
modules), HTTP Basic authentication, Redis `AUTH` and FTP `USER`/`PASS`. *Investigate → Logins* in the top
bar lists the usernames, passwords and pairs tried in the window, with how many sources tried
each. The source profile lists what that source tried, in order. In Patterns, *Login* groups
sources by the pair they tried. *Wordlist* groups sources by the first three pairs they tried
in order, which tends to identify one dictionary, and so one family of bots.

**What the passwords say.** Under the lists in *Logins*, the console reads the passwords:

- **Shape and length** of the attempts: empty, the same as the user name, digits only,
  lowercase letters, letters and digits, with symbols. Factory defaults ("admin", "1234") and
  dictionaries of human passwords look different.
- **Made for this antenna.** The console learns each antenna's name, the sensor name it
  reports, its address and its host names (reverse DNS and the feed URL). Passwords that
  contain one of them are listed apart and raise an alert, once per source and password:
  someone looked at this host before trying.
- **In breaches.** For the 40 most tried passwords, the console asks Have I Been Pwned's
  Pwned Passwords how often each appears in breaches. It uses k-anonymity: only the first five
  characters of the password's SHA-1 hash are sent, the service answers with every hash that
  starts with them (padded, so even the size says nothing), and the match is made in the
  console. Answers are cached for a week. A short reading sums it up: mostly leaked dictionaries,
  mostly factory defaults, or a mix. Switch it off with `lookup.pwned_passwords: false`.

## What changed

*Investigate → Changes* compares one day with the day before, from the long memory. It shows:
- sources and records;
- how many sources had never been seen before, how many came back after a pause, and how many
  were not seen again;
- ports no source had touched in the previous week;
- ports, countries and networks with more or fewer sources;
- patterns first seen that day, and patterns that grew or shrank.

Days are UTC. The current day is still being counted, and the memory is written once a minute,
so "today" is a partial picture. `/api/changes?ago=1` returns the same for yesterday.

## Practice

*Practice* in the top bar turns the traffic into exercises, with points, ranks and streaks.
Everything is kept in `practice.db` in `data_dir`.

**Cases.** A record at the top interest level (`practice.case_level`, 3) opens a case, one per
source a day and at most `practice.cases_per_day` (20). A case shows the evidence only: when,
which record and port, where from, the request or the commands. You can investigate as you like:
the source profile is one click away. Then answer the questions an analyst asks during triage:

- what the source is doing;
- which bot family or which exploit;
- whether the exploit's CVE is in CISA KEV;
- whether the address is in your IoC lists;
- whether the console had heard it on an earlier day;
- what verdict you would give.

The console then shows its own reading, question by question, with a short explanation. Each
right answer is worth 10 points. An optional prediction (will it come back on another day
within a week?) is settled from the long memory and counted apart. Cases left open for
`practice.open_days` (7) are put away.

**Missions.** Three a day, picked from templates (a source back after days away, a recognised
bot family, a scanner held five minutes in a tarpit, an exploit in KEV, a password made for the
antenna, a new pattern, a crowded pattern, a shell session that asked for a download, a rare
tool, a third tarpit visit within the hour, a country never heard before). Two of the three
come from those that happened in the past week, so they can usually be done. Give the address
of a source that fits; the console checks it against the records that qualified. A mission is
worth 20 points. Each has a hint.

**Logbook.** One entry a day: records, sources and countries; the best catch; the longest tarpit
hold and shell session; what was heard for the first time ever (countries, networks, families,
techniques, exploits, tools); cases, points and missions. The *species of the week* is the
family, technique or exploit heard from the most sources in the last seven days.

**Ranks and streaks.** Trainee, analyst tier 1 (100 points), tier 2 (400), threat hunter (1000),
lead hunter (2500). A streak counts the days in a row with at least one case solved or mission
done.

## Analysis

*Investigate → Analysis* opens five views over all sources at once.

**Campaigns.** Sources are tied together when they share at least two distinctive patterns:
- exploits;
- download servers;
- wordlists and logins;
- HTTP and TLS clients;
- payloads;
- decoy actions.

TCP fingerprints and port sets are left out because thousands of unrelated sources share
them. So are patterns with more than 150 members, which are background noise rather than a
campaign. Each group is drawn as a graph: red for sources in IoC lists, grey for research
scanners, yellow for the rest. A dot opens the profile, and the shared patterns are listed
under the graph.

**Ports together.** A matrix of the 30 busiest ports: each cell is the share of one port's
sources that also touched the other. Next to it, the pairs found together far more often than
chance would give (lift ≥ 3). These pairs are counted only over sources that touched 20 ports
or fewer, because wide sweeps scan everything together and say nothing about target lists. A
standing pair, such as 37215 with 52869, is often one botnet's list.

**Rhythm.** Records or sources by day of the week and hour (UTC), from the long memory, for
everything, one country or one network. The memory keeps one row per hour for each. Office
hours on weekdays suggest people at work; the whole week lit evenly is automation. A source
that starts at about the same time on four days or more gets "comes back on schedule" in its
profile.

**Undeclared scanners.** Sources that touched 40 ports or more and are in no published list
of research scanners, with a reverse DNS button. Networks with three or more of them are listed
apart. Those that also sent exploits or logins come last and are marked.

**Exploits and KEV.** Each known exploit seen here, when it first arrived, and how many days
after CISA added its CVE to the KEV catalogue.

## Squelch and audio

**Squelch.** The *SQ* slider above the spectrum works like a radio's squelch. It hides the sources
quieter than N records in the window (2, 3, 5, 10, 20, 50, 100 or 500). With ⇅ it works the
other way round and shows only the quiet ones: the rare, weak signals that the busy scanners
drown out. It sets the *At least* / *At most* records filters, so it also applies to exports and
saved views.

**Audio.** *Audio* plays the traffic that passes the filters as it arrives:
- the pitch follows the destination port, from low ports to high, on a semitone scale;
- the sound follows the kind of record: a short click for a SYN, a softer tone for a payload,
  a buzz for a decoy action, a long low note when the tarpit catches someone;
- known exploits play two notes;
- sources in IoC lists play louder;
- left and right follow the source's longitude.

When more arrives than can be played note by note (about 25 per second), the excess stays
silent, except records at interest level 2 or more, which always play. The browser starts sound only after a click, and the
volume slider sits next to the button.

## Tarpit

The *Tarpit* tab answers one question: does the tarpit catch anything? Counting records
misleads here. A scanner leaves one record for every port it touches, while a client held for
an hour leaves only two. So the tab counts sources and seconds over the selected window:

- **By port.** How many sources *knocked* (sent a SYN to the port), how many *came in*
  (completed the connection and met the tarpit), and the median, 90th percentile and longest
  stay. Most Internet scanning is discovery: a SYN, then a reset when the port answers. Only a
  small share comes back to connect.
- **How long connections stayed.** Short stays mean clients gave up, usually on a timeout while
  waiting for a real banner. Stays of an hour mean the client never gave up.
- **Why they left.** The client closed the connection, the time limit was reached, the client
  stopped reading, or the antenna restarted.
- **Not in the records.** Counters each antenna reports in `/v1/status`: connections refused
  over the per-source or total limit, writes held back by the bandwidth cap, and seconds held
  since it started. The console asks for them once a minute.
- **Held the longest.** The sources that lost the most time; a click opens the profile.

## Query

*Investigate → Query* runs SQL over the history (`console.db`) and the long memory
(`memory.db`, as `memory.…`). It is for questions the page has no button for.

Queries run on a separate read-only connection. Only `SELECT` is allowed (with `WITH`, joins
and SQLite's JSON functions), and nothing can write, attach or change a setting. A query stops
after 5 seconds and returns at most 1000 rows. Two can run at once.

| Table | What it holds |
|---|---|
| `ev` | the records of the history, one column per field: `time`, `ip`, `antenna`, `kind`, `port`, `cc`, `asn`, `org`, `lists`, `exploits`, `points_to`, `logins`, `protocol`, `path`, `user_agent`, `detail` (JSON) and the raw `line` |
| `events`, `alerts`, `notes` | the tables underneath |
| `memory.source_days` | one row per source and day, for `memory.days` |
| `memory.pattern_days`, `memory.patterns_seen` | patterns per day, and when each was first and last seen |

A condition on `ts` (for example `ts > unixepoch() - 3600`) uses the index and keeps
queries fast. JSON columns are opened with `json_extract` and `json_each`. *Examples…* lists a
few queries to start from. An `ip` column in the result opens the source profile. Switch the
console off with `web.sql: false`.

## Filters

All filters apply to the map, the waterfall, the lists and the counters at once. Each section
of the panel folds away with a click on its name and shows how many of its settings differ from
the default; a section with active settings stays open, and the panel's title counts them all.

| Filter | Values |
|---|---|
| Window | last 5 min, 15 min, 1 h, 6 h, 24 h, or everything loaded |
| Antennas | check boxes; sources seen by more than one antenna, or *only here*: sources a single antenna saw in the window (whatever antennas are ticked) |
| Record kinds, transport | check boxes |
| IoC lists | listed or not / only listed / only unlisted, which lists, and a minimum score |
| Research scanners | show / hide / only |
| Activity per source | at least / at most so many records in the window |
| Your labels | any source, only labelled ones, only unlabelled ones, or one label |
| Destination ports | "only" and "never" lists: `22, 80, 8000-8100` |
| Sources | "only" and "never" lists of addresses and networks: `198.51.100.0/24`, `2001:db8::` |
| Country | ISO codes, "only" and "never" |
| Network | AS numbers, "only" and "never" |
| Content | text found anywhere in the record detail, or `/regex/`; "only records with data" |
| Known exploits | only records that match a known exploit or probe, only exploits, only probes |

**Summaries.** An antenna in `both` mode sends each record and, every 5 minutes, one summary
per source (`summary`, with counts such as `syn:3`). The console leaves out the summaries of an
antenna that also sends raw records, so the same traffic is not counted twice; tick only
*summary* among the record kinds to see them. From an antenna that sends only summaries, they
are always shown.

Filters live in the address (`#ioc=yes&ports=22`), so a view can be bookmarked or shared.
**Views** keep a set of filters under a name on the console itself (*Save*, then pick it from
*Views…*), for everyone who uses it. The page loads up to 50 000 records when it opens and keeps
up to 60 000.

## Exports and address lists

*Export* gives every record that matches the current filters as CSV, JSON or JSON Lines (one
record per line, the easiest for `jq`, pandas or DuckDB), or the list of their source addresses,
one per line, most active first. Records are streamed, compressed on the way when the browser
accepts it: there is no limit on how many, and the console never holds them all in memory.
Filters on whole sources (seen by several antennas, record counts, verdict, tag) read the history
twice, so those exports take longer.

```
/api/export/ips.txt?ioc=yes&w=86400          # the filters, as in the page address
/api/export/ips.txt?view=Listed%20last%20hour # or a saved view
/api/export/ips.txt?view=...&min=5            # only sources with at least 5 records
```

The list works as a URL alias in OPNsense or pfSense, and as a feed for most other tools. A
firewall cannot log in: set `web.export_token_file` to a file with a long random token (at
least 32 characters) and add `&token=<token>` to the URL. The token opens the address list and
nothing else. *Copy address list URL* copies the URL of the current view or filters.

Exports read the history, so they cover up to `history.hours` (24 by default, up to 720), not
only what the page holds. A longer history needs more disk: at a few records a second, count
roughly 150–200 MB a day, and raise `history.max_mb` to match.

## Alerts

Simple and explainable, with no learning beyond a one-hour baseline:

| Alert | When |
|---|---|
| New pattern | a pattern first seen in the last `memory.new_hours` reaches `memory.new_pattern_alert` sources |
| New source in IoC lists | a listed address shows up for the first time in the last `history.hours`, and its record reaches interest level `alerts.new_listed_min_level` (3, the top level; 0 for all) |
| New sources in IoC lists, hourly | how many listed sources came for the first time in the last hour without doing more than scanning (`alerts.listed_digest`) |
| Spike on a port | a port gets `spike_factor` times (5) its usual 5-minute volume, and at least `spike_min` (50) records; no alert when one source, or research scanners alone, made `spike_one_source_share` (80%) of them. The alert names the busiest source |
| Backscatter | responses from `backscatter_min_sources` (3) reflectors of one service in five minutes (a reflection attack on this address), or errors about forged packets towards as many hosts; once an hour per service |
| First data on a port | a listener or decoy records data on a port that never had any before |

The console stays quiet for `alerts.warmup_min` (60) minutes after it starts, and shows at most
10 alerts of one kind per minute. Alerts are kept for 30 days. Click one to filter on its
source or port. The buttons above the list show how many alerts of each kind there are and
show only one kind.


### Watched addresses

*Investigate → Watchlist* (or *Watch* in a source's profile) lists addresses and networks
(CIDR, at most /8 or /16 for IPv6) that matter to you: a source that attacked you before, a
customer's network, a scanner you want to follow. As soon as one shows up as a source:

- a **critical alert**: it stays on screen until clicked, sounds (even with the audio off; the
  browser needs one click on the page first), flashes the tab title and, if you allow it in the
  Watchlist window, shows a desktop notification. Browsers allow these only on HTTPS pages
  (or localhost): on plain http the window says so, and an ntfy webhook is the way to get them
  on a phone;
- every record from it is marked (🚨) and gets the top interest level;
- then at most one alert every `alerts.watch_repeat_min` minutes (10) while it keeps coming,
  saying how many records it sent in between.

Adding an address also tells how many records of it the history already holds. Entries added
on the page are kept in the console's database; entries in the configuration (`watch`) are
always there and cannot be removed from the page:

```yaml
watch:
  - { address: 203.0.113.7, note: "brute-forced the NAS in March" }
  - { address: 198.51.100.0/24, note: "customer network" }
alerts:
  webhooks:
    - { url: "http://homeassistant.local:8123/api/webhook/flensburg" }   # JSON
    - { url: "https://ntfy.sh/my-secret-topic", format: ntfy }           # phone push
```

**Webhooks** receive critical alerts only: `json` posts the alert as it appears on the page
(`type`, `level`, `ip`, `title`, `detail`, `t`), for a Home Assistant webhook trigger or any
automation tool; `ntfy` posts the detail as text with the title, urgent priority and a tag, for
an [ntfy](https://ntfy.sh) topic. A webhook that fails is logged and not retried.

## Wall display

*Wall* (or `http://<console>/?wall`, handy for a screen that shows it all the time) hides the
panels and buttons and leaves the map, the waterfall, the counters, a ticker of the last records
and the alert notices, full screen. Escape leaves it. Filters still apply: open
`/?wall#rs=hide&w=3600` to show the last hour without research scanners.

## Enrichment

**Network owners DB-IP does not know.** For IPv4 addresses missing from DB-IP's ASN data, the
console asks a second table, from [iptoasn.com](https://iptoasn.com) (public domain, PDDL 1.0),
downloaded once a week (about 7 MB; `geo.asn_fallback: false` turns it off).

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
| `ipsum` | IPsum: addresses with the number of public blocklists that name them (30+ lists) | Unlicense |

IPsum is a *scored* list: an address counts as listed from score 3 (`min_score`), but its score
is shown and can be filtered on whatever it is. Other lists can be added under `ioc.feeds`: a
URL, a format (`lines` for one address or network per line, `spamhaus-json`, `scored`), a
refresh interval and, for lists that need a key, a header name and a file holding the key. The
last good copy of each list is kept in `data_dir` and used when the publisher does not answer.

**Research scanners.** The OpenFilters
[internet-scanners](https://github.com/OpenFilters/internet-scanners) collection (Unlicense)
names the networks of about 75 organisations that scan the whole Internet for research or
attack-surface products. It is downloaded once a day as a single archive. Scanners are not
"bad" or "good": the filter lets you hide them to see what is left, or look only at them.
Groups of the collection that name no organisation (such as `scanners`) are shown by the name
of the network's owner instead.

**MISP warninglists.** The [MISP warninglists](https://github.com/MISP/misp-warninglists)
(CC0 or BSD-2-Clause) name addresses that are often mistaken for threats. The console downloads
about 45 of them once a day, one small file each (about 4 MB in all), and reads them in groups:

| Group | Lists | What it changes |
|---|---|---|
| research scanners | Censys, Shodan, BinaryEdge, Stretchoid, LeakIX, Onyphe, Rapid7, ShadowServer and about 30 more | a declared research scanner when OpenFilters does not know the address |
| public DNS resolvers | `public-dns-v4`, `public-dns-v6` | tag `network:resolver`: a resolver does not scan, so a SYN "from" one is forged and a DNS answer from one is reflection |
| sinkholes | `sinkholes` | tag `network:sinkhole` |
| well-known services | `crl-ip`, `whats-my-ip`, `smtp-sending-ips` | tag `network:service` |
| VPN and relays | `vpn-ipv4`, `vpn-ipv6`, `icloud-private-relay` | tag `network:vpn`: many people share the address |
| data centres | `datacenter-ipv4`, `datacenter-ipv6` | tag `network:hosting`: a rented server |

The profile shows them as badges, the *AI prompt* includes them, and *Status* lists what was
loaded. Several lists collect data published by others (provider ranges, VPN and resolver lists),
which keeps its own terms; nothing is redistributed. `intel.warninglists: false` turns them off;
`intel.warninglists_extra` adds more lists by name (address lists only).

**Shodan InternetDB.** When you open a record, the console asks InternetDB what is known about
the source: open ports, tags (for example `compromised`, `self-signed`), hostnames and known
vulnerabilities. Only public addresses, only on request, cached for 12 hours and at most 30 a
minute. InternetDB needs no key and is free for non-commercial use under Shodan's terms; switch
it off with `lookup.internetdb: false`.

## History

Enriched records are kept on disk (SQLite, `console.db` in `data_dir`) for `history.hours`
(24) and at most `history.max_mb` (300 MB), whichever comes first. After a restart the console
shows its picture again, resumes each antenna exactly after the last record it stored, and does
not raise the same alerts twice. `history.enabled: false` keeps everything in memory only.

**Repeated records.** A bot stuck in a loop sends the same SYN, the same shell session, or a login
attempt on the same decoy, tens of thousands of times. The history keeps the first `history.repeat_keep`
(5) of each in full; from then on one row an hour stands for the rest. That row is the first
record of the hour plus `rl`: how many there were (`n`), `first` and `last`, every login tried
with its count (`cr`, up to 300 distinct, `more` for those left out), the logins that got in
(`acc`), and for VNC up to 300 challenge/response pairs whose password was not recovered (`vnc`).
Sessions are alike when they come from the same address and antenna, on the same port, with the
same commands once addresses and made-up names are taken out; a new download server or binary
starts a new count. SYNs are alike when they go to the same port
with the same TCP fingerprint and TTL; their row keeps the latest source ports (`sp`). Records from watched addresses and logins aimed at you are always kept whole.
The live view, counters, alerts and long memory see every record either way, and record counts
in exports and in the `repeats` column of SQL queries include the rolled ones. The antenna's own
archive is not touched. `history.repeat_keep: 0` stores every record.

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
| `antennas[].backlog` | 2000 | records to load from the antenna the very first time |
| `antennas[].lat`, `lon` | | where the antenna is (optional) |
| `geo.download` | `dbip` | `dbip` or `none` |
| `ioc.presets` | `[feodo, spamhaus-drop, ipsum]` | lists offered without a key |
| `research.enabled` | true | known research scanners |
| `history.repeat_keep` | 5 | how many times the same SYN, session or login attempt of a source is stored in full (0: always) |
| `lookup.internetdb` | true | Shodan InternetDB lookups from the detail view |
| `history.hours`, `history.max_mb` | 24, 300 | records kept on disk |
| `memory.days`, `memory.max_mb` | 30, 300 | one line per source and pattern per day |
| `memory.new_hours`, `memory.new_pattern_alert` | 24, 10 | when a pattern is new, and when it raises an alert |
| `lookup.rdns` | true | reverse DNS in the profile |
| `intel.kev` | true | CISA Known Exploited Vulnerabilities, downloaded daily |
| `intel.cloud` | all five | cloud providers whose ranges are downloaded: `aws`, `gcp`, `oracle`, `digitalocean`, `linode` |
| `intel.tor` | true | Tor exit relays |
| `intel.epss` | true | FIRST EPSS scores for the known exploits' CVEs, daily |
| `intel.warninglists` | true | MISP warninglists, daily; `intel.warninglists_extra` adds lists by name |
| `misp.enabled` | false | sightings to your MISP; also `url`, `key_file`, `ca_file`, `verify_tls`, `source`, `min_level` (2), `skip_research`, `interval_s` (300), `repeat_h` (6), `max_per_batch` |
| `vnc.wordlist_file` | | a password list tried in the background to recover VNC passwords; also `vnc.wordlist_max` (20000), `vnc.cracks_per_source_hour` (60) |
| `lookup.pwned_passwords` | true | breach counts for the most tried passwords (k-anonymity, hash prefixes only) |
| `lookup.ripestat` | true | RIPEstat routing and abuse contact, from the profile |
| `lookup.urlhaus_key_file` | | abuse.ch Auth-Key for URLhaus checks from the profile |
| `correlation.max_sources` | 50000 | sources kept for profiles and patterns (about 1 kB each) |
| `practice.enabled` | true | also `case_level` (3), `cases_per_day` (20), `open_days` (7) |
| `watch` | | addresses and networks always watched (`address`, `note`) |
| `alerts.watch_repeat_min` | 10 | minutes between two alerts for one watched source |
| `alerts.webhooks` | | where critical alerts go besides the page (`url`, `format`: `json` or `ntfy`) |
| `alerts.enabled` | true | also `new_listed_source`, `new_listed_min_level`, `listed_digest`, `port_spike`, `new_data_port`, `spike_factor`, `spike_min`, `spike_one_source_share`, `backscatter`, `backscatter_min_sources` (3), `warmup_min` |
| `web.port` | 8080 | |
| `web.users_file` | | optional basic authentication |
| `web.export_token_file` | | token that opens the address list for firewalls |
| `web.max_clients` | 16 | browsers at once |
| `web.sql` | true | read-only SQL from the page (*Query*) |
| `memory.trend_alert` | true | alert when a tag stands out against its usual number |
| `web.cyberchef_url` | the public CyberChef | where *CyberChef* links point; empty removes them |
| `web.max_rate` | 500 | records per second sent to each browser on average; bursts of 20 seconds pass, what is left after that is counted as skipped |
| `buffer` | 20000 | records kept in memory for browsers that open later |

The console resumes each antenna from the last record it stored, so neither a network break
nor a restart loses records (as long as the antenna still has them in its archive).

## Access

The console has no accounts of its own. Either publish it only behind a reverse proxy that
authenticates, or set `web.users_file` to a file of `user:hash` lines (one per person):

```sh
flensburg-console hash-password      # prints the hash to put after "user:"
```

The page sends a strict Content-Security-Policy, loads nothing from other sites and needs no
outbound access from the browser. Changes (saving or deleting a view) need a header that only
the page itself sends, so another site cannot make them through your browser.

## Deploy with Portainer (GitOps)

The stack file [`examples/console-stack.yaml`](../examples/console-stack.yaml) is meant to be used
as a **Git stack**: Portainer clones the repository, deploys the file and redeploys when it
changes. Nothing secret is in the repository; the certificates and the configuration are created
once in Portainer and referenced by name.

1. **Certificate.** Where the antenna certificates were made, add a client certificate for the
   console (the antenna needs no change):

   ```sh
   sh make-feed-certs.sh <antenna address> console
   ```

   If the antenna feed has `allow_from`, or a firewall in front of it, add the public address
   the console connects from.

2. **Secrets** (Portainer: *Swarm → Secrets → Add secret*, paste the file contents):

   | Secret name | File |
   |---|---|
   | `flensburg_ca` | `tls/clients-ca.crt` |
   | `flensburg_console_crt` | `tls/console.crt` |
   | `flensburg_console_key` | `tls/console.key` |

3. **Config** (*Swarm → Configs → Add config*): name `flensburg_console_yaml`, content from
   [`examples/console.yaml`](../examples/console.yaml) with your antenna's address and position.
   Keep the paths under `/run/secrets/` as they are. If you want a login, add a fourth secret
   with the users file and set `web.users_file` to its path.

4. **Stack** (*Stacks → Add stack → Repository*):
   - Repository URL: `https://github.com/mmesenasco/flensburg`, reference `refs/heads/main`,
     compose path `examples/console-stack.yaml`.
   - Environment variables, if you want to change a default: `FLENSBURG_CONSOLE_TAG`
     (`edge` by default; use a release line such as `0.1` to stay on releases),
     `FLENSBURG_CONSOLE_PORT` (8098), `FLENSBURG_CONSOLE_MEMORY` (512M),
     `FLENSBURG_CONSOLE_NODE` (host name of the node to run on, `rpi1` by default; see
     `docker node ls`). The data volume stays on that node; if the node changes, the geolocation
     databases and IoC lists are simply downloaded again.
   - *GitOps updates*: switch on automatic updates, by polling (for example every 5 minutes)
     or with the webhook, and **re-pull image** so a new `edge` image is fetched. With a release
     tag the stack only changes when a new image of that line appears.

5. Open `http://<node>:8098/`.

**Changing the configuration.** Swarm configs cannot be edited in place. Create a new config
with another name (for example `flensburg_console_yaml_2`), set `FLENSBURG_CONSOLE_CONFIG` to
that name in the stack's environment variables and update the stack; remove the old config
afterwards. Rotating a certificate works the same way with a new secret name, changed in the
stack file by a pull request.

**If something is wrong.** The *Status* tab of the page lists every antenna, IoC list and the
geolocation database with the last error. `docker service logs <stack>_console` has the details.
`flensburg-console check-config console.yaml` validates a file before it becomes a config.

The container runs as an unprivileged user with a read-only root file system. It uses around
100–200 MB of memory; the geolocation databases (about 135 MB on disk, in the data volume) are
read through memory mapping.
