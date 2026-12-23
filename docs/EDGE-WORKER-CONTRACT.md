# Cloudflare edge Worker contract

The collector sends edge probes to the separately deployed Worker configured by the
GitHub Actions secrets `WORKER_URL` and `WORKER_AUTH`. The maintained module entry point is
[`cloudflare/fastnodes-worker.js`](../cloudflare/fastnodes-worker.js), and its canonical
testable handler lives in [`cloudflare/worker-core.mjs`](../cloudflare/worker-core.mjs).

For the Cloudflare Dashboard's single-file editor, use the generated
[`cloudflare/fastnodes-worker-dashboard.mjs`](../cloudflare/fastnodes-worker-dashboard.mjs)
file. It is generated from the same canonical core by
`python3 scripts/build_cloudflare_worker_dashboard.py`; CI rejects a stale bundle.
Do not paste an independently maintained copy of the Worker into the Dashboard.

## Request

The collector sends a JSON object containing a `targets` array. Each target has:

- `id`: integer unique within the request batch
- `host`: endpoint hostname or IP address used for the TCP connection
- `port`: endpoint port
- `tls`: `true`
- `sni`: effective TLS server name; this may differ from `host`

The Worker connects to `host:port` and applies `sni` as the TLS server name. It must not
replace a custom SNI with the endpoint hostname. The Worker accepts at most 25 targets
per request and rejects an oversized batch with HTTP 413 rather than silently truncating it.

## Runtime and resource limits

The checked-in [Wrangler configuration](../cloudflare/wrangler.toml) pins the Worker
compatibility date to `2026-08-04`. That date enables Cloudflare's Node.js compatibility
runtime by default, which the Worker needs for the supported `node:tls.connect()` and
`node:net.isIP()` APIs. Cloudflare documents `node:tls.connect()` as supported and the
TLS API as partially supported; this Worker uses only the documented `connect()` path.

The Worker:

- Runs at most four active probes concurrently.
- Uses a four-second timeout per active probe; queue waiting is not charged to that timer.
- Uses the Cloudflare `cloudflare:sockets` API for plain TCP and `node:tls.connect()` for TLS.
- Requires `socket.authorized === true` for a TLS pass.
- Never disables certificate verification.
- Bounds error-reason text to 250 characters.
- Rejects request bodies larger than 64 KiB before JSON parsing.
- Reports Cloudflare policy blocks separately as `tcp: blocked-address`.

The four-probe cap leaves headroom beneath Cloudflare's documented simultaneous outgoing
connection limit. Do not increase it without reviewing the platform socket limits and
the real deployment behavior.

## Release and deployment label

The current FastNodes product release is **v1.1**. The collector expects the exact edge
Worker label `fastnodes-worker-v1.1`. The user-provided Dashboard build labelled
`fastnodes-worker-v3.5.0` is not accepted by this release. Its SNI application and TLS
authorization checks match the contract, but it does not include the canonical source's
64 KiB request-body limit. Do not solve this by changing the collector's expected label
or merely renaming the old script. Replace it with the generated v1.1 bundle after
reviewing the current live script. Deployment is a separate Cloudflare operation.

## Response

Return a JSON object containing:

- `workerVersion`: deployment build label (normally `fastnodes-worker-v1.1`)
- `results`: one result for every accepted target, in request order

Each result includes:

- `id`: the exact target ID
- `tcp`: non-empty connection status; `ok` means TCP was established
- `tls`: `ok` or `failed` when a TLS result is known
- `sni`: the exact DNS SNI configured for the TLS handshake, only after TCP connects and a DNS SNI was applied
- `reason`: bounded diagnostic text when an outcome includes an error

A pre-TCP failure has a non-`ok` `tcp` result and no SNI echo. Once TCP connects, a
custom-SNI hostname is echoed only after it has been applied to the TLS connection.
If the TLS handshake then fails, the result can still confirm the applied SNI.

## Certificate-validation distinction

The Worker reports TLS success only when the certificate is authorized. The collector's
ordinary `verified_tls.txt` stage is intentionally more permissive: it accepts a completed
TLS handshake even when a free endpoint presents a self-signed or otherwise untrusted
certificate. Therefore an edge TLS pass and a collector TLS pass are **not identical tests**.
Both are partial-connectivity evidence; neither proves a working proxy tunnel. A full Xray
round-trip remains the strongest current-run evidence.

## Collector acceptance rules

- A result ID outside the current batch, a duplicate ID, or an invalid status is ignored.
- Missing or malformed TCP status is not credited.
- If requested SNI differs from the endpoint hostname, an exact case-insensitive
  `sni` echo is mandatory.
- A legacy response without an SNI field is accepted only when intended SNI equals the endpoint hostname.
- Pre-TCP failures are vantage/connectivity outcomes, not TLS failures.
- Missing or mismatched SNI after TCP leaves the node not-tested by the edge TLS stage.
- Edge failures do not remove nodes from the broad catalogue.

The collector logs the Worker build label. Only the exact supported label for this source
revision, `fastnodes-worker-v1.1`, receives the +20 ranking promotion. Missing or different
labels remain unverified by the edge stage; their positive TLS handshakes are logged but do
not affect ranking. They are not node-removal or collection-failure conditions. The label is
configured metadata, not a cryptographic attestation of the deployed script bytes.

## Automated and controlled tests

Run the Worker core tests locally with:

```bash
node --test cloudflare/worker-core.test.mjs
```

These tests exercise authentication, request validation, the 25-target limit, concurrency,
custom-SNI application/echo, IP-literal SNI omission, TLS handshake errors, and certificate
authorization. CI runs the same tests.

Unit tests exercise the exact handler and probe logic but cannot prove that the external
Cloudflare service has been deployed with this source. After every Worker deployment, use
a controlled TLS endpoint that records ClientHello SNI:

| Scenario | Expected Worker result | Collector interpretation |
|---|---|---|
| TCP succeeds; custom SNI is applied; trusted TLS succeeds | `tcp: ok`, `tls: ok`, exact `sni` echo | Edge-verified |
| TCP succeeds; custom SNI is applied; TLS/certificate fails | `tcp: ok`, `tls: failed`, exact `sni` echo | Tested failure; not removed |
| TCP fails before TLS | Non-`ok` `tcp`; no SNI echo | Not tested by edge TLS |
| TCP succeeds but SNI is absent or mismatched | Missing or mismatched `sni` | Not tested; never credited |

For custom SNI, inspect the recorded ClientHello rather than trusting the echoed response
field alone. This is the only way to prove that the external service actually used the
requested value.

## Deployment checklist

For a Wrangler deployment, use `cloudflare/fastnodes-worker.js` and
`cloudflare/wrangler.toml`. For a Dashboard single-file replacement, paste the generated
`cloudflare/fastnodes-worker-dashboard.mjs` contents into the **existing** edge Worker
service. Do not create a second service accidentally.

1. Inspect the currently deployed Worker and confirm the target service name before replacing it.
2. Keep the existing Cloudflare secret named `AUTH`; never copy it into source code.
3. Set the Worker compatibility date to `2026-08-04` or later and the variable
   `WORKER_BUILD=fastnodes-worker-v1.1`. The checked-in Wrangler config already carries
   the compatibility date and build label.
4. Keep the GitHub Actions secret `WORKER_AUTH` matched to `AUTH`; keep the endpoint in
   `WORKER_URL`. Do not change either secret as part of a Worker source update.
5. Run `node --test cloudflare/worker-core.test.mjs` and confirm the generated bundle is
   current with `python3 scripts/build_cloudflare_worker_dashboard.py --check`.
6. Smoke-test authentication, normal custom-SNI behavior, and an authenticated request
   body larger than 64 KiB (expected HTTP 413). Never print the AUTH value in logs.
7. Confirm a response reports `fastnodes-worker-v1.1` and that the next collection log
   reports the supported build before expecting edge-positive results to receive credit.

The repository deployment workflow keeps edge deployment disabled by default and requires
an explicit confirmation input. This PR does not deploy or alter the live Worker.

Never commit the AUTH secret, embed it in source, or put it in the request body.
