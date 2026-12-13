# Running flensburg in a DMZ behind your firewall

On a dedicated small machine in a DMZ, flensburg sees the noise aimed at **your own** public
address, which is what matters for the networks you defend. The design keeps the rest of your
network safe even if the sensor is compromised one day.

## 1. Principles

- **Dedicated machine.** The sensor runs nothing else and is not part of a cluster.
- **One network interface,** in its own DMZ segment. The firewall decides who talks to whom;
  the sensor never routes.
- **The DMZ never opens connections towards the internal network.** Consumers inside pull the
  feed. Push stays off.
- **No outbound traffic** from the sensor except DNS and NTP (HTTPS only while updating).

## 2. Hardware

Anything with 1–2 GB of RAM, a Gigabit Ethernet port and a 64-bit Linux works: an arm64 board
(for example NanoPi R3S or NEO3 Plus, Orange Pi Zero 3) or a used x86 thin client. Prefer eMMC
or SSD to a microSD card, or use a high-endurance card. Install Debian 12 or 13 and Docker Engine
with the compose plugin; the images exist for `amd64` and `arm64`.

## 3. Firewall rules

Names below are generic; the example after the table uses OPNsense.

| # | Direction | Source | Destination | Ports | Action |
|---|---|---|---|---|---|
| 1 | WAN → DMZ | any | sensor | every TCP port **except** those of your real services | forward (port forward / DNAT, source address unchanged) |
| 2 | LAN → DMZ | consumer host(s) | sensor | TCP 8843 (feed) | allow |
| 3 | LAN → DMZ | admin host | sensor | TCP SSH port | allow |
| 4 | DMZ → LAN | sensor | any | any | **block** |
| 5 | DMZ → any | sensor | your DNS resolver, NTP servers | UDP/TCP 53, UDP 123 | allow |
| 6 | DMZ → any | sensor | any | any | **block** (open HTTPS only while updating) |

Answers to connections that arrive through rule 1 are allowed by the firewall state table; rule
6 does not affect them.

**Real services stay out of the forward.** If ports 80/443 reach your reverse proxy, or 5060 your
PBX, leave them out of rule 1 and list them in `ports.exclude`. Their traffic is visible in your
firewall and reverse-proxy logs instead.

**Never forward the feed port or the SSH port from the WAN.** Keep both in `ports.exclude`.

### Example: OPNsense

1. *Interfaces*: assign a free port as `DMZ` with its own subnet (for example `10.66.10.1/24`);
   give the sensor a static address in it (for example `10.66.10.10`).
2. *Firewall → NAT → Port Forward*: interface `WAN`, protocol `TCP`, destination `WAN address`,
   destination port range `1–65535`, redirect target `10.66.10.10`, same ports, filter rule
   association "Add associated filter rule". Put port forwards for your real services
   **above** this one: the first match wins.
3. *Firewall → Rules → LAN*: allow `LAN host(s) → 10.66.10.10:8843` and your admin host to the
   SSH port.
4. *Firewall → Rules → DMZ*: allow `10.66.10.10 → DNS/NTP`; then block `DMZ net → LAN net` and
   `DMZ net → any`.
5. If you use reflection (NAT loopback), keep it disabled for this forward: internal clients
   should reach the sensor on its DMZ address.

### Example: a home router without a DMZ segment

Many home routers offer a "DMZ host" setting that forwards every unrequested port to one
machine. It works, but the sensor then sits on the same network as your devices, and nothing
stops it from reaching them if it is compromised. Prefer a router or firewall that can put it in
a separate segment; otherwise run flensburg on a VPS instead (see
[deploy-vps.md](deploy-vps.md)).

## 4. Install and start

Same as on a VPS, from [step 5 of the VPS guide](deploy-vps.md#5-create-the-feed-certificates)
onwards: certificates for the sensor's **internal** address (the one consumers use, for example
`10.66.10.10`), configuration, `opencanary.conf`, `docker compose up -d`. In `flensburg.yaml`:

- `sensor.interface`: the DMZ interface;
- `ports.exclude`: the SSH port, the feed port and every port your real services use;
- `feed.allow_from`: the consumer addresses, as a second layer behind the firewall.

## 5. Check

- From a consumer: `curl` on `/v1/status` with its client certificate.
- From the internet (for example a phone on mobile data): connect to a decoy port of your public
  address and look for the record in `/v1/records`.
- From the sensor: `curl -m 5 https://example.org` must **fail** (rule 6), and so must any
  connection to a LAN address (rule 4).
