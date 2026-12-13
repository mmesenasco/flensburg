# The feed

flensburg never sends data on its own: consumers **pull** records from a read-only HTTPS feed. The
sensor therefore needs no route and no credentials towards the consumer's network.

## Endpoints

| Request | Answer |
|---|---|
| `GET /v1/records?after=<seq>&limit=<n>` | records with `seq` greater than `after`, oldest first, as JSON Lines (`application/x-ndjson`) |
| `GET /v1/summaries?after=<seq>&limit=<n>` | only `summary` records, same cursor and headers as `/v1/records` |
| `GET /v1/scanners.txt?window=<w>` | public source addresses seen in the last `w` (`30m`, `24h`, `7d`; default `24h`, at most `7d`), one per line, sorted (`text/plain`, header `X-Flensburg-Count`) |
| `GET /v1/stream?after=<seq>&kinds=summary` | live stream (Server-Sent Events): the backlog after the cursor, then every record as soon as it is stored |
| `GET /v1/status` | sensor and archive state, counters (JSON) |

`after` defaults to 0, `limit` to 1000 (at most `feed.max_limit`). Unknown parameters, repeated
parameters and anything but `GET` are refused. A single answer never exceeds 16 MiB.

`/v1/scanners.txt` works as-is with firewall URL aliases (OPNsense, pfSense) and with readers of
plain indicator lists. Only public addresses are listed: private, loopback, link-local and
documentation ranges never are. The list survives restarts: it is rebuilt from the summaries
in the archive.

### Response headers of `/v1/records`

| Header | Meaning |
|---|---|
| `X-Flensburg-Next-After` | the value to pass as `after` next time (the last `seq` returned, or your `after` if nothing new) |
| `X-Flensburg-First-Seq` | oldest record still in the archive |
| `X-Flensburg-Last-Seq` | newest record written |
| `X-Flensburg-Gap` | `true` if some records you asked for were already removed by retention |
| `X-Flensburg-Schema` | `flensburg/1` |

### Reading loop

1. Start with `after=0` (or the last value you stored).
2. Request `/v1/records?after=<after>&limit=1000`.
3. Process the lines; store `X-Flensburg-Next-After` as the new `after` only after processing.
4. If the answer was full (`limit` lines), ask again at once; otherwise wait (for example 30 s).
5. If `X-Flensburg-Gap` is `true`, you were away longer than the archive keeps data: note it, it
   is not an error.

`/v1/status` also works as a heartbeat: if it stops answering, the sensor is down.

## Live stream

`/v1/stream` is a Server-Sent Events stream (`text/event-stream`), for consumers that show data
as it happens:

```
retry: 5000

id: 1842
event: record
data: {"schema":"flensburg/1","seq":1842,...}

: keepalive
```

- Each record is one event with its `seq` as `id`. Browsers' `EventSource` and most SSE
  clients resend it as `Last-Event-ID` when they reconnect, so nothing is lost; `after=<seq>`
  does the same explicitly. Without either, the stream starts with new records only.
- `kinds=summary` streams only summaries.
- `event: gap` means some requested records had already left the archive.
- A `: keepalive` comment every 15 s keeps idle connections open through proxies.
- At most `feed.max_streams` streams at once (8); more are refused with 503. The last
  `feed.stream_buffer` records (20000) are kept in memory, so live streams do not read the
  archive; a stream that resumes from further back reads the archive until it catches up.

Access control is the same as for the other endpoints.

## Access control

Every request passes, in order:

1. **TLS**, required. With `feed.client_ca` set, only clients presenting a certificate signed by
   that CA can even complete the handshake (mutual TLS, recommended).
2. **Address allow-list** (`feed.allow_from`), when set.
3. **Rate limit** per client address (`feed.requests_per_minute`, default 120).
4. **Bearer token** (`Authorization: Bearer <token>`), when `feed.tokens_file` is set. Tokens are
   at least 32 characters, one per line. Without `client_ca`, tokens require `allow_from`.

Keep the feed port out of the firewall forward to the sensor's other ports, and allow it only
from the consumer's address.

## Certificates

[`examples/make-feed-certs.sh`](../examples/make-feed-certs.sh) creates a private CA, the feed
certificate and one client certificate with the extensions strict TLS clients need:

```sh
sh examples/make-feed-certs.sh 203.0.113.10 consumer   # the address consumers use
```

| File | Goes to |
|---|---|
| `feed.crt`, `feed.key`, `clients-ca.crt` | the sensor (`feed.tls_cert`, `feed.tls_key`, `feed.client_ca`) |
| `clients-ca.crt`, `consumer.crt`, `consumer.key` | the consumer (trust anchor and client identity) |
| `ca.key` | offline: it signs new client certificates |

Run the script again with another client name to add a consumer; the CA is reused.

Test from the consumer side:

```sh
curl --cacert clients-ca.crt --cert consumer.crt --key consumer.key \
  "https://203.0.113.10:8843/v1/records?after=0&limit=5"
```
