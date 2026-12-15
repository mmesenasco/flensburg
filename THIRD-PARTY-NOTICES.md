# Third-party notices

flensburg only copies code from projects whose licenses are compatible with the Apache License 2.0
(MIT, BSD, ISC, Apache-2.0, Unlicense). Programs under the GPL are used only as separate,
optional components and are never copied into or linked with flensburg.

## Runtime dependencies

| Package | License | Use |
|---|---|---|
| [aiohttp](https://github.com/aio-libs/aiohttp) | Apache-2.0 (with MIT parts) | HTTPS feed |
| multidict, yarl, propcache, frozenlist, aiosignal (aiohttp dependencies) | Apache-2.0 | |
| aiohappyeyeballs (aiohttp dependency) | PSF-2.0 | |
| attrs (aiohttp dependency) | MIT | |
| [pydantic](https://github.com/pydantic/pydantic) | MIT | configuration validation |
| [PyYAML](https://github.com/yaml/pyyaml) | MIT | configuration parsing |

## Console (`flensburg[console]`, image `flensburg-console`)

| Package or file | License | Use |
|---|---|---|
| [maxminddb](https://github.com/maxmind/MaxMind-DB-Reader-python) | Apache-2.0 | reading geolocation databases |
| [cryptography](https://github.com/pyca/cryptography) | Apache-2.0 or BSD-3-Clause | the fast DES used by the optional VNC wordlist pass |
| [Leaflet](https://github.com/Leaflet/Leaflet) 1.9.4, `console/static/vendor/leaflet.*` | BSD-2-Clause, Copyright (c) 2010-2023 Volodymyr Agafonkin, (c) 2010-2011 CloudMade | map |
| [topojson-client](https://github.com/topojson/topojson-client) 3.1.0, `console/static/vendor/topojson-client.min.js` | ISC, Copyright 2012-2019 Michael Bostock | reading the borders file |
| [world-atlas](https://github.com/topojson/world-atlas) 2.0.2, `console/static/vendor/countries-110m.json` | ISC, Copyright 2013-2019 Michael Bostock; borders from [Natural Earth](https://www.naturalearthdata.com/) (public domain) | country borders |

Data the console downloads at run time from its publishers, and never redistributes:

| Data | Terms |
|---|---|
| [DB-IP Lite](https://db-ip.com/db/lite.php) city and ASN databases | CC BY 4.0; attribution shown on the map |
| [iptoasn.com](https://iptoasn.com) IPv4 to ASN table | Public domain (PDDL 1.0); downloaded weekly as a second source of network owners |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/) address list | CC0 |
| [Spamhaus DROP](https://www.spamhaus.org/drop/) | Spamhaus DROP terms of use |
| [IPsum](https://github.com/stamparm/ipsum) | Unlicense |
| [OpenFilters internet-scanners](https://github.com/OpenFilters/internet-scanners) | Unlicense |
| [Shodan InternetDB](https://internetdb.shodan.io/), one address at a time, on request | free for non-commercial use under Shodan's terms |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | public domain (US government work) |
| Address ranges published by AWS, Google Cloud, Oracle Cloud, DigitalOcean and Akamai Linode | published by each provider for anyone to use |
| [Tor Project bulk exit list](https://check.torproject.org/torbulkexitlist) | published by the Tor Project for anyone to use |
| [RIPEstat](https://stat.ripe.net/) data API, one address at a time, on request | RIPE NCC terms of service |
| [Pwned Passwords](https://haveibeenpwned.com/Passwords) range API, hash prefixes on request | free to use; attribution to Have I Been Pwned |
| [EPSS](https://www.first.org/epss/) scores for the CVEs of the known exploits | published openly by FIRST |
| [abuse.ch URLhaus](https://urlhaus.abuse.ch/), one host at a time, on request, with the user's own key | abuse.ch terms of use |
| [MISP warninglists](https://github.com/MISP/misp-warninglists), one file per list, daily | CC0 1.0 or BSD-2-Clause; several lists collect data published by others (cloud providers, VPN lists, resolver lists), which keeps its own terms |

## Separate components (not part of the flensburg package)

| Component | License | Use |
|---|---|---|
| [OpenCanary](https://github.com/thinkst/opencanary) 0.9.10 | BSD-3-Clause | decoy services, in its own image (`opencanary/Dockerfile`, published as `flensburg-opencanary`); flensburg generates its configuration and reads its log; a few small edits are applied at build time (`opencanary/patch.py`, listed in `docs/opencanary.md`) |

## Ideas and code taken from other projects

| Project | License | What |
|---|---|---|
| [endlessh](https://github.com/skeeto/endlessh) | Unlicense | the slow endless SSH banner technique used by the `ssh` tarpit (reimplemented) |
| [JA4](https://github.com/FoxIO-LLC/ja4) (TLS client fingerprinting only) | BSD-3-Clause, Copyright (c) FoxIO | the JA4 fingerprint of TLS ClientHello messages, implemented from the published specification in `console/dissect.py`. The rest of the JA4+ family is under the FoxIO License and is not used |
| [MITRE ATT&CK®](https://attack.mitre.org/) | ATT&CK Terms of Use: royalty-free licence for research, development and commercial purposes. © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. | technique identifiers and names in `console/attack.py`, mapped to the console's tags by hand |
