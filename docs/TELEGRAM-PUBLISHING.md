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

Each post uses the same compact layout:

- Country flag and estimated country/city, when present in the collector's remark.
- Protocol, transport, and security, such as `VLESS · WS · REALITY`.
- Available IP family and runner-side TCP connect time.
- A concise `Xray verified` status.
- Exactly one complete share link in a preformatted code block for easy copying.

The flag is taken from the collector-generated location remark; it is not guessed from a hostname. Missing location or connectivity metadata is omitted rather than invented.

### Incremental delivery and recovery

Only exact share-link lines not already recorded by the Telegram delivery ledger are eligible. The publisher checkpoints the SHA-256 fingerprint after **each successful Telegram message**, so a failed or interrupted run resumes without reposting messages it already confirmed. A limited 429 retry loop honors Telegram's explicit `retry_after` value; ambiguous network timeouts are not retried automatically because Telegram may already have accepted the post.

Posts are paced conservatively. Progress is written to the Actions log every 25 confirmed messages.

The delivery ledger is stored on the dedicated `telegram-state` branch at `state/telegram-posted-config-messages-v2.sha256`. It is intentionally separate from the `outputs` branch: collection output publication and Telegram state updates therefore do not overwrite each other's changes. The existing message-only ledger retains previously confirmed exact-link deliveries; hashes from the old TXT/CSV document publishing are not used as message-delivery evidence.

Existing channel posts are not edited when the layout changes. The compact format applies to newly published messages; already confirmed configurations remain in the delivery ledger and are not reposted just to change their appearance.

The message-only ledger is only for Telegram delivery idempotency. It does not participate in or change FastNodes' normalized server/IP + port + secure-authentication node identity or source-priority deduplication.

### Recent-node duplicate protection

In addition to the exact-link delivery ledger, the publisher keeps a chronological rolling history of the **10 most recently confirmed Telegram posts** at `state/telegram-recent-published-v1.json` on the dedicated `telegram-state` branch. Each record contains a one-way node-identity fingerprint, the exact-link fingerprint, Telegram message ID when returned, and UTC publication time. Raw share links and authentication material are not stored in this history file.

Before posting, the publisher:
- Blocks exact share links already present in the long-lived delivery ledger.
- Blocks a node whose normalized identity appears in the latest 10 successful publications, even when its label, transport, SNI, path, or URI formatting changed.
- Removes duplicate node identities from the current snapshot before sending, so the same node cannot be selected twice in a single run.

The recent-history fingerprint uses the same `semantic_node_identity()` implementation as output validation: normalized server/IP + remote port + secure authentication material. It deliberately does not introduce a second FastNodes node-identity policy. Different servers/IPs, ports, or secure authentication material remain separate.

The existing unordered exact-link ledger cannot reveal the publication order or reconstruct canonical node identities for old posts. Therefore the new chronological history starts empty on the first run after deployment and fills from newly confirmed posts; the existing exact-link ledger remains intact and continues protecting all of its recorded configurations.


## Per-config information

- **GeoIP:** country/city is extracted from the collector-generated config remark. These are database estimates of the advertised endpoint's network location, not proof of the server's physical location. Unknown or conflicting locations are omitted.
- **TCP connect time:** for TCP-based protocols, the publisher measures the TCP connection handshake from the GitHub Actions runner after DNS resolution. The compact message label is `TCP 74 ms`, for example; it is **not** end-user ping, end-to-end proxy latency, or the Xray round-trip duration. The probe only attempts globally routable addresses. It is omitted when unavailable and skipped for UDP-based protocols such as Hysteria2, TUIC, and WireGuard.
- **Endpoint/DNS family:** literal IP endpoints are labelled by their advertised address family. Hostnames show their globally routable DNS families (IPv4, IPv6, or both); a DNS AAAA record is not proof that the proxy works over IPv6.
- **Runner TCP family:** when a TCP handshake succeeds, the post reports which address family the GitHub Actions runner used. This is separate from the endpoint's full DNS family set and is not end-user latency.
- **Verification:** every config in these posts comes from the current-run `verified.txt`, so the Xray full proxy round-trip passed. This does not make an untrusted public proxy safe to use.

## Failure behavior and testing

- Manual smoke runs with a nonzero `source_limit` do not post.
- Failed collection, validation, or output publication prevents Telegram publishing.
- An empty `verified.txt` does not seed an empty channel or post a historical fallback.
- Missing Telegram secrets cause a clear skip; the next configured successful production run performs the initial seed.
- No new eligible configs means no Telegram post.
- Telegram API errors do not fail the collection job. Successful messages are recorded individually; the history-persistence step retries its outputs-branch update.
- CI runs `python3 scripts/telegram_publish.py --self-test`; the self-test makes no network requests.
- Telegram publishing is a separate workflow with its own 90-minute job budget. A failure there does not change the result of the collection workflow.

The publisher sends no overall collection statistics or status messages. The channel contains only individual configuration messages, each with its own metadata and one copyable config block; no files or CSVs are posted.
