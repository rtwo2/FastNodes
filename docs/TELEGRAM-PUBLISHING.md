# Telegram channel publishing

FastNodes publishes only current-run Xray-verified configurations to a public Telegram channel. Every configuration is a separate, copyable text message with its own information. The channel receives no subscription-file uploads, CSV files, media albums, multi-config messages, collection summaries, run announcements, source reports, or batch statistics.

## One-time Telegram setup

1. Create a bot with [@BotFather](https://t.me/BotFather) using `/newbot`. Copy the token.
2. Create a **public channel** and choose its public username.
3. Add the bot as a channel administrator with permission to post messages.
4. In the GitHub repository, open **Settings → Secrets and variables → Actions** and add:
   - `TELEGRAM_BOT_TOKEN`: the token from BotFather.
   - `TELEGRAM_CHANNEL_ID`: the public channel username including the `@` (for example, `@your_channel`).

Never commit the bot token or put it in workflow YAML, logs, or issue comments. If it is exposed, revoke it with BotFather and replace the GitHub secret.

## What gets published

### First successful publish

The publisher reads the current `sub/verified.txt` snapshot from a successful full collection, but **never uploads that file**. Every eligible line is sent as its own Telegram text message.

Each post contains:
- Information for that one config: protocol, transport, security, available GeoIP country/city, IP family, and optional TCP-connect timing.
- The current-run Xray full proxy round-trip PASS label.
- Exactly one complete share link in a copyable `<code>` field.

There are no `.txt` or `.csv` attachments, no media albums, and no message containing multiple configs.

### Later workflow runs

Only exact share-link lines not already recorded by the Telegram message-delivery ledger are eligible. Each newly eligible configuration is published in the same one-config-per-message format. Posts are paced at 1.1 seconds to respect Telegram's guidance for messages sent to a single chat.

The message-only ledger is `state/telegram-posted-config-messages-v2.sha256` on the `outputs` branch. It fingerprints the exact serialized share-link line with SHA-256, records an entry only after Telegram confirms its message delivery, and persists successful partial batches so a later run can resume. If an exact line disappears and later returns, it is not reposted.

The `v2` ledger intentionally starts a fresh history: hashes from the previous ledger represented configs bundled inside a document upload, not individual copyable channel posts. The next successful production run therefore republishes the current-run verified snapshot as individual config messages. This ledger still does not participate in, replace, or change FastNodes' normalized server/IP + port + secure-authentication node identity or source-priority deduplication.

## Per-config information

- **GeoIP:** country/city is extracted from the collector-generated config remark. These are database estimates of the advertised endpoint's network location, not proof of the server's physical location. Unknown or conflicting locations are omitted.
- **TCP connect time:** for TCP-based protocols, the publisher measures the TCP connection handshake from the GitHub Actions runner after DNS resolution. It is labelled as runner-side TCP connect time, **not** end-user ping, end-to-end proxy latency, or the Xray round-trip duration. The probe only attempts globally routable addresses. It is omitted when unavailable and skipped for UDP-based protocols such as Hysteria2, TUIC, and WireGuard.
- **Protocol, transport, security, and IP family:** parsed from the config URI and, where possible, the endpoint used by a successful TCP probe.
- **Verification:** every config in these posts comes from the current-run `verified.txt`, so the Xray full proxy round-trip passed. This does not make an untrusted public proxy safe to use.

## Failure behavior and testing

- Manual smoke runs with a nonzero `source_limit` do not post.
- Failed collection, validation, or output publication prevents Telegram publishing.
- An empty `verified.txt` does not seed an empty channel or post a historical fallback.
- Missing Telegram secrets cause a clear skip; the next configured successful production run performs the initial seed.
- No new eligible configs means no Telegram post.
- Telegram API errors do not fail the collection job. Successful messages are recorded individually; the history-persistence step retries its outputs-branch update.
- CI runs `python3 scripts/telegram_publish.py --self-test`; the self-test makes no network requests.

The publisher sends no overall collection statistics or status messages. The channel contains only individual configuration messages, each with its own metadata and one copyable config link; no files or CSVs are posted.
