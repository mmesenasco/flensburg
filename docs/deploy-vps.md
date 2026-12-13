# Running wanze on a small VPS

A VPS is the simplest way to try wanze: the sensor gets its own public address, and nothing on
your own network is exposed. The noise it sees is the noise aimed at the VPS address, which is
as good as any other for development and load testing.

> This release records SYN packets only (no listeners, decoys, tarpits or feed yet). Records go
> to a local file; the guide will grow with each release.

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
2. **Move SSH off port 22**, which wanze uses as a tarpit. Keep your current session open while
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

wanze must receive traffic on every TCP port except the ones you keep for yourself:

| Rule | Source | Ports |
|---|---|---|
| allow | any | TCP 1–65535 |
| allow | your own address only, if it is fixed | TCP 52022 (SSH), TCP 8843 (feed, later) |

If the provider firewall cannot restrict a port to one source address, leave SSH open with key
authentication only, and protect the feed with mutual TLS (the default in the configuration).

UDP can stay closed: wanze records UDP only when `udp.enabled` is set, and never answers it.

## 4. Limit outbound traffic

A sensor exposed on every port has to be treated as something that may one day be compromised.
It needs no outbound traffic except DNS, NTP and, during updates, HTTPS to the image registry.
A minimal `nftables` sketch:

```
table inet wanze_egress {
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

## 5. Configure and start

```sh
mkdir -p ~/wanze && cd ~/wanze
curl -fsSLO https://raw.githubusercontent.com/mmesenasco/wanze/main/compose.example.yaml
curl -fsSL -o wanze.yaml https://raw.githubusercontent.com/mmesenasco/wanze/main/examples/wanze-vps.yaml
ip -br link                       # set sensor.interface in wanze.yaml to the public interface
docker compose -f compose.example.yaml run --rm wanze check-config /etc/wanze/wanze.yaml
docker compose -f compose.example.yaml up -d
```

The compose file runs wanze as a non-root user with a read-only filesystem, only the
`NET_RAW` and `NET_BIND_SERVICE` capabilities, and a 256 MB memory limit.

## 6. Check that it works

```sh
docker compose -f compose.example.yaml logs --tail 5 wanze      # start and stats lines
docker compose -f compose.example.yaml exec wanze tail -n 3 /var/lib/wanze/records.jsonl
```

On a public address the first scans usually arrive within minutes. Each line is one SYN in the
[`wanze/1` format](output-format.md). The `stats` line on standard error counts what was
captured, ignored (excluded ports, malformed packets) and dropped.
