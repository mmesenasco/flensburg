# Running flensburg on a small VPS

A VPS is the simplest way to try flensburg: the sensor gets its own public address, and nothing on
your own network is exposed. The noise it sees is the noise aimed at the VPS address, which is
as good as any other for development and load testing.

> This release runs all parts of the sensor: SYN capture, listeners, OpenCanary decoys, tarpits,
> summaries and the feed.

## 1. Pick a server

| Need | Why |
|---|---|
| a **public IPv4 address of its own**, all ports reachable | "NAT VPS" offers that share one address and give you a few ports do not work; IPv6-only servers see much less noise |
| 1 vCPU, **1 GB RAM**, 10 GB disk | the whole stack is built to fit this budget |
| Linux with a recent kernel (Debian 12 or 13) | packet capture uses `AF_PACKET` sockets |
| a provider firewall you can open to all TCP ports | most providers filter inbound traffic by default |

Read the provider's acceptable use policy before you start. A sensor that only receives
traffic, and never scans or attacks anyone, is normally fine, but the provider's terms decide.

*Example:* the smallest IONOS "VPS Linux XS" (1 vCore, 1 GB, 10 GB NVMe) fits. Its Cloud Panel
has a firewall policy attached to each server that must be opened as described in step 3.

## 2. Prepare the system

1. Create the server with Debian and an SSH key; disable password login.
2. **Move SSH off port 22**, which flensburg uses as a tarpit. Keep your current session open while
   you test the new port:

   ```sh
   echo "Port 52022" | sudo tee /etc/ssh/sshd_config.d/10-port.conf
   sudo systemctl restart ssh
   ssh -p 52022 user@server   # from a second terminal, before closing the first one
   ```

3. With 1 GB of RAM, add a small swap file as a safety net:

   ```sh
   sudo fallocate -l 1G /swapfile && sudo chmod 600 /swapfile
   sudo mkswap /swapfile && sudo swapon /swapfile
   echo "/swapfile none swap sw 0 0" | sudo tee -a /etc/fstab
   ```

4. Install Docker Engine with the compose plugin, following Docker's guide for Debian.

## 3. Open the provider firewall

flensburg must receive traffic on every TCP port except the ones you keep for yourself:

| Rule | Source | Ports |
|---|---|---|
| allow | any | TCP 1–65535 |
| allow | your own address only, if it is fixed | TCP 52022 (SSH), TCP 8843 (feed) |

If the provider firewall cannot restrict a port to one source address, leave SSH open with key
authentication only, and protect the feed with mutual TLS (the default in the configuration).

UDP can stay closed: flensburg records UDP and ICMP only when `udp.enabled` / `icmp.enabled`
are set, and never answers them. It reads them before the firewall, so a closed port is still
recorded; see [UDP and ICMP](configuration.md#udp-and-icmp) to keep the kernel from answering.

## 4. Limit outbound traffic

A sensor exposed on every port has to be treated as something that may one day be compromised.
It needs no outbound traffic except DNS, NTP and, during updates, HTTPS to the image registry.
A minimal `nftables` sketch:

```
table inet flensburg_egress {
  chain output {
    type filter hook output priority 0; policy drop;
    ct state established,related accept   # answers to inbound connections
    oif lo accept
    udp dport { 53, 123 } accept
    tcp dport 53 accept
    # tcp dport 443 accept                # uncomment only while pulling images or updating
  }
}
```

Apply it after Docker is installed and the image is pulled, and test SSH before logging out.

## 5. Create the feed certificates

On your own computer (not on the VPS), with the VPS public address:

```sh
curl -fsSLO https://raw.githubusercontent.com/mmesenasco/flensburg/main/examples/make-feed-certs.sh
sh make-feed-certs.sh 203.0.113.10 consumer
```

Copy `tls/feed.crt`, `tls/feed.key` and `tls/clients-ca.crt` to `~/flensburg/tls/` on the VPS. Keep
`consumer.crt`, `consumer.key` and `clients-ca.crt` for the consumer, and `ca.key` offline.
See [the feed](feed.md) for details.

## 6. Configure and start

```sh
mkdir -p ~/flensburg/tls && cd ~/flensburg
curl -fsSLO https://raw.githubusercontent.com/mmesenasco/flensburg/main/compose.example.yaml
curl -fsSL -o flensburg.yaml https://raw.githubusercontent.com/mmesenasco/flensburg/main/examples/flensburg-vps.yaml
# copy the three feed files into ~/flensburg/tls, then make root their owner: the container runs as
# root without the capability to read files owned by others
sudo chown -R root:root tls && sudo chmod 600 tls/feed.key
ip -br link                       # set sensor.interface in flensburg.yaml to the public interface
# Docker replaces a missing file with an EMPTY DIRECTORY when it mounts it: check first.
ls -l flensburg.yaml tls/feed.crt tls/feed.key tls/clients-ca.crt
docker compose -f compose.example.yaml run --rm --no-deps flensburg check-config /etc/flensburg/flensburg.yaml
# Write to a temporary file, so an error never leaves an empty opencanary.conf behind.
docker compose -f compose.example.yaml run --rm --no-deps -T flensburg \
  opencanary-config /etc/flensburg/flensburg.yaml > opencanary.conf.new \
  && mv opencanary.conf.new opencanary.conf
docker compose -f compose.example.yaml up -d
```

The compose file runs flensburg with a read-only filesystem, every capability dropped except
`NET_RAW` and `NET_BIND_SERVICE`, `no-new-privileges`, and a 256 MB memory limit. The process is
root inside the container because Docker gives added capabilities only to root; without the
other capabilities that root cannot read or change files it does not own.

### If a container keeps restarting

| Log line | Cause and fix |
|---|---|
| `cannot read /etc/flensburg/flensburg.yaml: Is a directory` | `flensburg.yaml` was missing when the stack started, and Docker created a directory in its place. `docker compose down`, `rmdir flensburg.yaml` (and any other empty directory created the same way, such as `tls`), put the real file there, start again. |
| `Failed to decode json from /etc/opencanaryd/opencanary.conf` | `opencanary.conf` is empty or not JSON. Generate it again as above. |
| `cannot capture on 'eth0'` | wrong interface name: check `ip -br link` and set `sensor.interface`. |
| `cannot listen on port N` | another service uses that port (often SSH on 22): move the service, or exclude the port. |
| `cannot load the feed certificates` | missing files in `tls/`, or not owned by root: `chown -R root:root tls`. |

## 7. Check that it works

On the VPS:

```sh
docker compose -f compose.example.yaml logs --tail 5 flensburg        # start and stats lines
docker compose -f compose.example.yaml logs --tail 5 opencanary   # "Canary running!!!"
```

From the consumer, with its certificate:

```sh
curl --cacert clients-ca.crt --cert consumer.crt --key consumer.key \
  "https://203.0.113.10:8843/v1/records?after=0&limit=3"
curl --cacert clients-ca.crt --cert consumer.crt --key consumer.key \
  https://203.0.113.10:8843/v1/status
```

On a public address the first scans usually arrive within minutes. Each line is one SYN in the
[`flensburg/1` format](output-format.md). The `stats` line on standard error counts what was
captured, ignored (excluded ports, malformed packets), dropped and served. The archive keeps
7 days (at most 2 GB) and survives restarts: numbering continues where it stopped.
