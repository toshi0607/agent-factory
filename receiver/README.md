# gce-receiver

A Cloudflare Worker that Google Cloud Tasks can deliver HTTP tasks to while a
recorder observes the delivery. It answers each attempt with a scripted status
and lets the recorder read back what arrived.

## URLs

| Request | Answer |
|---|---|
| Any method on `/r/<run>/<h>/<script>/<label>` | The scripted status, with an empty body |
| `GET /log/<run>/<h>` with `Authorization: Bearer <key>` | `{"records":[...]}` in arrival order. Nothing is deleted, so it can be polled while deliveries continue |
| `DELETE /log/<run>/<h>` with the same header | 204 with an empty body. Everything stored for that run and `h` is deleted |
| Anything else, including a wrong or missing key | 404 with an empty body |

- `run`: `^[a-z0-9][a-z0-9-]{0,62}$`
- `h`: the lowercase hex SHA-256 of a key that only the recorder knows. Use a
  long random ASCII key, new for each run
- `script`: 1 to 10 statuses from 200, 404, 429, 500, and 503, separated by dots
- `label`: `^[a-z0-9-]{1,40}$`

The attempt index is the number of arrivals already stored for the same run,
`h`, script, and label. The answer is the script entry at that index, and the
last entry repeats. For example, `503.200` answers 503 once and then 200.
`DELETE` resets the index, so send it only after the last delivery.

The path must be sent exactly as above. A path that only matches after
resolving `/./`, `/../`, `%2e`, or a backslash gets a 404 if it reaches the
Worker in that form. Cloudflare may resolve it before the Worker runs.

A 502 with an empty body means that the receiver itself failed. No script can
ask for a 502.

`testdata/vectors.json` lists valid paths with the expected status, and invalid
paths, for testing other implementations of the same rule. `arrivals_before` is
the number of arrivals already stored for that exact path.

## Safety properties

- It makes no outbound requests, never redirects, and puts no request data in
  the answer to a delivery.
- It holds no secret. The URL contains only the hash of the key.
- A record keeps only the `x-cloudtasks-*`, `content-type`, and `user-agent`
  headers, up to 256 characters each, and the first 8 KiB of the body.
- Each run and `h` keeps at most 50 records. Later deliveries get an answer but
  are not stored, so their attempt index stops increasing.
- Records are deleted on `DELETE`, or one hour after the first one. Reading them
  does not extend that hour.
- Workers observability is off, so requests are not kept in logs.

There is no allowlist of callers. Anyone who knows the host can pick a key of
their own and store, read, and delete records under it within these limits, so
delete the Worker when it is not in use.

## Test

```sh
npm ci
npm run typecheck
npm test
npm run build
```

The tests run in the local Workers runtime. None of these commands needs a
Cloudflare account.

## Deploy and delete

```sh
npx cf deploy --dry-run   # builds and validates, uploads nothing
npx cf deploy
npx cf workers delete gce-receiver
```

Deleting the Worker also deletes its stored records.
