# Telegram channel publishing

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

The separate **Publish Telegram configs** workflow starts only after a successful production collection has published the new `outputs` snapshot. It can also be started manually to resume delivery.

Every eligible line from the current `sub/verified.txt` snapshot is sent as a separate Telegram text message. The publisher never uploads the subscription file, a CSV, an album, or a message containing multiple configs.

### Message layout

Each post uses a consistent, compact card-style layout:

- A location pin, country flag, and city-first estimated location, when present in the collector's remark.
- Protocol, transport, and security as compact inline tags, such as `VLESS · WS · REALITY`.
- A prominent `FULL XRAY VERIFIED` status.
- Endpoint IP family for literal IPs, or public DNS families for hostnames.
- The measured full Xray proxy round-trip time, labelled `Xray RTT`; this is available for every config in a new current-run verified snapshot.
- Endpoint IP family for literal IPs, or public DNS families for hostnames.
- A divider and a clearly labelled `CONFIGURATION` section containing exactly one complete share link in a preformatted code block for easy copying.

The message remains text-only and one config per post.

The flag is taken from the collector-generated location remark; it is not guessed from a hostname. Missing location or address-family metadata is omitted rather than invented. For older output snapshots that predate the latency sidecar, the publisher may show the legacy runner TCP handshake as a clearly separate fallback; it never relabels that measurement as Xray RTT.

### Incremental delivery and recovery

Only exact share-link lines not already recorded by the Telegram delivery ledger are eligible. The publisher checkpoints the SHA-256 fingerprint after **each successful Telegram message**, so a failed or interrupted run resumes without reposting messages it already confirmed. A limited 429 retry loop honors Telegram's explicit `retry_after` value; ambiguous network timeouts are not retried automatically because Telegram may already have accepted the post.

Posts are paced conservatively. Progress is written to the Actions log every 25 confirmed messages.

The delivery ledger is stored on the dedicated `telegram-state` branch at `state/telegram-posted-config-messages-v2.sha256`. It is intentionally separate from the `outputs` branch: collection output publication and Telegram state updates therefore do not overwrite each other's changes. The message-only ledger retains every previously confirmed exact-link delivery and has no application-level rolling entry limit; hashes from the old TXT/CSV document publishing are not used as message-delivery evidence. It blocks an identical config link, not a different link that may point to the same underlying node. The publisher fails closed when an existing ledger is empty, contains a malformed hash, or cannot be decoded as UTF-8, rather than silently forgetting an entry and risking a repeat post.

Existing channel posts are not edited when the layout changes. The compact format applies to newly published messages; already confirmed configurations remain in the delivery ledger and are not reposted just to change their appearance.

## Per-config information

- **GeoIP:** country/city is extracted from the collector-generated config remark. These are database estimates of the advertised endpoint's network location, not proof of the server's physical location. Unknown or conflicting locations are omitted.
- **Xray RTT:** the collector times the successful full Xray check from the runner's local SOCKS inbound through the proxy to a validated HTTPS `/generate_204` request and its expected HTTP 204 response. The value is rounded to milliseconds and published in `sub/diagnostics/verified-latency.csv`, keyed by the SHA-256 of the exact verified config line. This is a full proxy round-trip measurement from the GitHub runner's network vantage, not ICMP ping or a guarantee of the latency an end user will experience. Because it measures the whole proxy path, it applies to TCP and UDP-based proxy protocols alike.
- **Legacy TCP fallback:** only when publishing an older output snapshot without the Xray RTT sidecar, the publisher can show the runner's TCP connection-handshake time for TCP-capable endpoints. It is labelled `Runner TCP`, is not proxy latency, and is skipped for UDP-based protocols such as Hysteria2, TUIC, and WireGuard.
- **Endpoint/DNS family:** literal IP endpoints are labelled by their advertised address family. Hostnames show their globally routable DNS families (IPv4, IPv6, or both); a DNS AAAA record is not proof that the proxy works over IPv6.
- **Verification:** every config in these posts comes from the current-run `verified.txt`, so the Xray full proxy round-trip passed. This does not make an untrusted public proxy safe to use.

## Failure behavior and testing

- Manual smoke runs with a nonzero `source_limit` do not post.
- Failed collection, validation, or output publication prevents Telegram publishing.
- An empty `verified.txt` does not seed an empty channel or post a historical fallback.
- Missing Telegram secrets cause a clear skip; the next configured successful production run performs the initial seed.
- No new eligible configs means no Telegram post.
- A failure to enqueue the independent Telegram publisher is visible as a failed `DispatchTelegram` job. The already-published `outputs` snapshot is not rolled back.
- Telegram API errors do not fail the collector job. Successful messages are recorded individually; the delivery-ledger persistence step retries its `telegram-state` branch update.
- Invalid UTF-8 in `verified.txt` is rejected before posting; configuration text is never silently rewritten with replacement characters.
- The Xray RTT sidecar must have valid positive timings and match the exact config hashes in `verified.txt`; a stale, partial, or malformed sidecar fails closed.
- CI runs `python3 scripts/telegram_publish.py --self-test`; the self-test makes no network requests.
- Telegram publishing is a separate workflow with its own 90-minute job budget. A failure inside that publisher workflow does not change the completed collector job result.

The publisher sends no overall collection statistics or status messages. The channel contains only individual configuration messages, each with its own metadata and one copyable config block; no files or CSVs are posted.
