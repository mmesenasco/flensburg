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

## Separate components (not part of the flensburg package)

| Component | License | Use |
|---|---|---|
| [OpenCanary](https://github.com/thinkst/opencanary) 0.9.10 | BSD-3-Clause | decoy services, in its own image (`opencanary/Dockerfile`, published as `flensburg-opencanary`); flensburg generates its configuration and reads its log |

## Ideas and code taken from other projects

| Project | License | What |
|---|---|---|
| [endlessh](https://github.com/skeeto/endlessh) | Unlicense | the slow endless SSH banner technique used by the `ssh` tarpit (reimplemented) |
