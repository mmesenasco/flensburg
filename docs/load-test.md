# Push and load testing

## Push (optional)

The feed is the recommended way out of the sensor: consumers pull, and the sensor never opens a
connection towards them. For labs, and for receivers that can only accept pushed data,
flensburg can also POST its records:

```yaml
push:
  enabled: true
  url: https://receiver.example/ingest
  token_file: /etc/flensburg/push.token      # optional: Authorization: Bearer <token>
  ca_file: /etc/flensburg/tls/receiver-ca.crt # optional: system store otherwise
  client_cert: /etc/flensburg/tls/push.crt    # optional: mutual TLS
  client_key: /etc/flensburg/tls/push.key
  records: all          # or "summary"
  batch_size: 500
  max_rate: 1000        # records per second; 0 = no limit (load tests only)
```

- Push reads the archive with its own cursor, like a feed consumer, and sends batches of JSON
  Lines (`Content-Type: application/x-ndjson`, headers `X-Flensburg-Schema`,
  `X-Flensburg-First-Seq`, `X-Flensburg-Last-Seq`).
- Only a `2xx` answer moves the cursor. Anything else, or a network error, is retried with
  exponential backoff (1 s up to 5 min). Nothing is dropped while it is still in the archive.
- The cursor is saved in the archive directory: restarts neither repeat nor skip records. On
  the very first start push begins with new records, not with the whole archive.
- `/v1/status` shows `push.after`, `push.lag` (records not yet accepted), the current backoff
  and the last error.

From a DMZ, keep push off: it needs a route from the sensor to the receiver.

## Replay

`flensburg replay` sends a recorded file of records to an endpoint, to measure how a receiver
copes with real traffic at higher rates. Record once from the feed:

```sh
curl --cacert clients-ca.crt --cert consumer.crt --key consumer.key \
  "https://sensor.example:8843/v1/records?after=0&limit=100000" > sample.jsonl
```

then replay it from a lab machine (not from the sensor):

```sh
flensburg replay sample.jsonl https://receiver.example/ingest --speed 10 --token-file token
flensburg replay sample.jsonl https://receiver.example/ingest --speed max --batch 2000 --loops 5
```

| Option | Meaning |
|---|---|
| `--speed N` | N times the original pace (gaps between records are kept, divided by N) |
| `--speed max` | as fast as the receiver answers |
| `--batch N` | records per request (default 500) |
| `--loops N` | send the file N times |
| `--token-file`, `--ca-file`, `--cert`, `--key` | authentication, as for push |

The report is JSON: records and batches sent, failed batches, elapsed time, records per
second, latency (p50, p95, p99, mean) and HTTP status counts. The exit status is 1 if any batch
failed. Sequence numbers are sent as recorded: a receiver that deduplicates by `seq` will see
repeated loops as duplicates.

## Memory budget

CI runs `pytest -m budget`: a burst of 400,000 SYN packets from 120,000 sources goes through
the capture handler, pipeline, summaries, scanner list and archive, and the peak memory must
stay under the 256 MB budget.
