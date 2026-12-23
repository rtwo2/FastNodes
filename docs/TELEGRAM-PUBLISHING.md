# Telegram channel publishing

> Applies to FastNodes release **v1.1**. Queue and delivery-ledger schema identifiers below are independent persistence formats, not product release versions.


FastNodes publishes only current-run Xray-verified configurations to a public Telegram channel. Each configuration is posted separately as a clean, copyable text message. Telegram delivery runs in its own workflow after collection succeeds, so channel publishing cannot consume the collection job's runtime budget.

## One-time Telegram setup

1. Create a bot with [@BotFather](https://t.me/BotFather) using `/newbot`. Copy the token.
2. Create a **public channel** and choose its public username.
3. Add the bot as a channel administrator with permission to post messages.
4. In the GitHub repository, open **Settings → Secrets and variables → Actions** and add:
   - `TELEGRAM_BOT_TOKEN`: the token from BotFather.
   - `TELEGRAM_CHANNEL_ID`: the public channel username including the `@` (for example, `@your_channel`).

Never commit the bot token or put it in workflow YAML, logs, or issue comments. If it is exposed, revoke it with BotFather and replace the GitHub secret.

## What gets published

The separate **Publish Telegram configs** workflow is dispatched only after a successful production collection has published its output snapshot. It can also be started manually to resume delivery.

The collection job creates an immutable artifact named `fastnodes-telegram-snapshot-<attempt>` containing that run's `verified.txt`, its Xray RTT sidecar and a manifest. The manifest binds the artifact to the collection run ID/attempt, source commit, published `outputs` commit SHA and SHA-256 checksums of both files. The publisher downloads the artifact from that exact collection run and validates the manifest before reading it. It never fetches the latest `outputs` branch to decide what that collection published.

The dispatch job appends `run_id:run_attempt:outputs_sha` to `state/telegram-pending-collections-v1.txt` on the dedicated `telegram-state` branch. The publisher drains this durable queue in FIFO order. Each eligible line from each queued immutable `verified.txt` snapshot is sent as a separate Telegram text message. The publisher never uploads the subscription file, a CSV, an album, or a message containing multiple configs.

### Message layout

Each post uses a consistent, compact card-style layout:

- A location pin, country flag, and city-first estimated location, when present in the collector's remark.
- Protocol, transport, and security as compact inline tags, such as `VLESS · WS · REALITY`.
- A prominent `FULL XRAY VERIFIED` status.
- The measured full Xray proxy round-trip time, labelled `Xray RTT`; this is available for every config in a new current-run verified snapshot.
- Endpoint IP family for literal IPs, or public DNS families for hostnames.
- A divider and a clearly labelled `CONFIGURATION` section containing exactly one complete share link in a preformatted code block for easy copying.

The message remains text-only and one config per post.

The flag is taken from the collector-generated location remark; it is not guessed from a hostname. Missing location or address-family metadata is omitted rather than invented. For older output snapshots that predate the latency sidecar, the publisher may show the legacy runner TCP handshake as a clearly separate fallback; it never relabels that measurement as Xray RTT.

### Incremental delivery and recovery

The delivery ledger stores two SHA-256 fingerprints after **each successful Telegram message**: the exact configuration-line hash (also used to match the Xray RTT sidecar) and a semantic delivery hash. For every supported protocol, including WireGuard, the semantic hash uses the shared validator's normalized server/IP + remote port + secure-authentication identity. Protocol spelling, transport, TLS/SNI, path, display remarks, and non-authentication profile settings do not create another node. The publisher therefore deduplicates a candidate when any earlier configuration with the same endpoint-auth identity was already posted.

The publisher checks both fingerprints against the all-time ledger and uses the semantic fingerprint to skip duplicate nodes within one snapshot. Existing exact-link ledger rows remain effective. During migration it also recognizes the former WireGuard path/query fingerprint for an exact historical URI, but old hash-only rows cannot be mapped back to an endpoint-auth identity when the old and new WireGuard links differ in non-authentication settings. New posts always store the canonical endpoint-auth fingerprint and exact-line hash.

The publisher checkpoints both fingerprints after **each successful Telegram message**, so a failed or interrupted run resumes without reposting messages it already confirmed. A limited 429 retry loop honors Telegram's explicit `retry_after` value; ambiguous network timeouts are not retried automatically because Telegram may already have accepted the post.

Posts are paced conservatively. Progress is written to the Actions log every 25 confirmed messages.

The delivery ledger, pending queue, and reconciliation audit are stored on the dedicated
`telegram-state` branch. The ledger path is
`state/telegram-posted-config-messages-v2.sha256`; the FIFO queue path is
`state/telegram-pending-collections-v1.txt`; the audit path is
`state/telegram-reconciled-deliveries-v1.txt`. They are intentionally separate from the
`outputs` branch: collection output publication and Telegram state updates therefore do
not overwrite each other's changes.

The branch retains an older full-repository snapshot for historical reasons. Current
publishing code and workflows must always come from `main`; never run workflows from
`telegram-state` or merge that branch into `main`. A future state-only cleanup must
archive the existing branch first and preserve the three files and their commit history.
 The all-time ledger has no application-level rolling entry limit; hashes from the old TXT/CSV document publishing are not used as message-delivery evidence. It fails closed when an existing ledger is empty, contains a malformed hash, or cannot be decoded as UTF-8, rather than silently forgetting an entry and risking a repeat post.

GitHub Actions permits only one running and one pending run in a concurrency group, so multiple dispatch events are not themselves a reliable queue. The durable branch queue is the source of truth: each production collection appends its own immutable snapshot reference, the single drainer processes all entries visible when it starts, and any unprocessed entry stays queued. A new dispatch can be coalesced without losing snapshots because a later drainer reads the complete queue. Successfully completed entries are removed from the latest branch state with a retry that preserves collection entries enqueued concurrently. A failed or interrupted item remains queued; confirmed messages remain protected by the ledger when the item is retried.

Existing channel posts are not edited when the layout changes. The compact format applies to newly published messages; already confirmed configurations remain in the delivery ledger and are not reposted just to change their appearance.

## Per-config information

- **GeoIP:** country/city is extracted from the collector-generated config remark. These are database estimates of the advertised endpoint's network location, not proof of the server's physical location. Unknown or conflicting locations are omitted.
- **Xray RTT:** the collector times the successful full Xray check from the runner's local SOCKS inbound through the proxy to a validated HTTPS `/generate_204` request and its expected HTTP 204 response. The value is rounded to milliseconds and published in `sub/diagnostics/verified-latency.csv`, keyed by the SHA-256 of the exact verified config line. This is a full proxy round-trip measurement from the GitHub runner's network vantage, not ICMP ping or a guarantee of the latency an end user will experience. Because it measures the whole proxy path, it applies to TCP and UDP-based proxy protocols alike.
- **Legacy TCP fallback:** only when publishing an older output snapshot without the Xray RTT sidecar, the publisher can show the runner's TCP connection-handshake time for TCP-capable endpoints. It is labelled `Runner TCP`, is not proxy latency, and is skipped for UDP-based protocols such as Hysteria2, TUIC, and WireGuard.
- **Endpoint/DNS family:** literal IP endpoints are labelled by their advertised address family. Hostnames show their globally routable DNS families (IPv4, IPv6, or both); a DNS AAAA record is not proof that the proxy works over IPv6.
- **Verification:** every config in these posts comes from the current-run `verified.txt`, so the Xray full proxy round-trip passed. This does not make an untrusted public proxy safe to use.

## Protected state branches and recovery

The outputs and telegram-state branches have active repository rulesets. The collection job and both publisher workflows keep their default GITHUB_TOKEN permissions read-only. The outputs publisher authenticates its branch update with the FastNodes-scoped OUTPUTS_PUBLISH_TOKEN; the Telegram enqueuer, drainer and recovery workflow authenticate state-branch updates with TELEGRAM_STATE_TOKEN. The personal-repository rulesets use the repository owner's User identity as the bypass actor, so these owner-issued tokens can bypass the rules. The automated publishers themselves use fast-forward updates and retry concurrent changes; never use force-push to repair Telegram state.

If Telegram confirms posts but the final state push fails, do not rerun the normal publisher immediately: the messages may already be visible while their fingerprints are missing from the ledger. First inspect the failed run's confirmed-post count, the pending queue entry and immutable fastnodes-telegram-snapshot artifact. Then run [Reconcile confirmed Telegram delivery](https://github.com/rtwo2/FastNodes/actions/workflows/reconcile-telegram-delivery.yml) with that collection run ID and the exact confirmed new-message count. The recovery validates the immutable manifest, adds fingerprints to the ledger, removes only that queue entry, writes an audit marker, and never calls Telegram's send API. Confirm the marker, ledger update and queue removal before resuming normal publishing.

Do not use the recovery workflow for a partial/ambiguous Telegram send; use it only when the publisher log proves the exact number of confirmed posts. If the count is not exact, inspect the ledger and Telegram channel manually before taking action.

## Failure behavior and testing

- Manual smoke runs with a nonzero `source_limit` do not post.
- Failed collection, validation, or output publication prevents Telegram publishing.
- An empty `verified.txt` does not seed an empty channel or post a historical fallback.
- Missing Telegram secrets leave the durable queue untouched; a later configured drainer can resume it.
- No new eligible configs means no Telegram post; after a successful no-op, that snapshot is acknowledged and removed from the queue.
- A failure to enqueue a collection snapshot or start the independent publisher is visible as a failed `DispatchTelegram` job. The already-published `outputs` snapshot is not rolled back, and the collection can be re-enqueued by a later recovery action if needed.
- Telegram API errors do not fail the collector job. The publisher checkpoints successful messages and stops on an ambiguous or definitive failure. The persistence step saves those confirmed fingerprints and removes only fully processed queue entries, retrying concurrent `telegram-state` updates without deleting newly enqueued work.
- A snapshot is acknowledged only after its immutable artifact and manifest validate and its publisher invocation returns successfully.
- Invalid UTF-8 in `verified.txt` is rejected before posting; configuration text is never silently rewritten with replacement characters.
- The Xray RTT sidecar must have valid positive timings and match the exact config hashes in `verified.txt`; a stale, partial, or malformed sidecar fails closed.
- CI runs `python3 scripts/telegram_publish.py --self-test` and `python3 scripts/telegram_queue.py --self-test`; both self-tests make no network requests.
- Telegram publishing is a separate workflow with its own 90-minute job budget. A failure inside that publisher workflow does not change the completed collector job result.

Each immutable artifact is retained for 90 days. The publisher sends no overall collection statistics or status messages. The channel contains only individual configuration messages, each with its own metadata and one copyable config block; no files or CSVs are posted.
