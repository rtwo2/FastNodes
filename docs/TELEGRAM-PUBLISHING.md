# Telegram channel publishing

FastNodes can publish a compact collection summary to a public Telegram channel after a successful full production collection.

## One-time Telegram setup

1. Create a bot with [@BotFather](https://t.me/BotFather) using `/newbot`. Copy the bot token.
2. Create a **public channel** and choose its public username.
3. Add the bot to the channel as an administrator with permission to post messages.
4. In the GitHub repository, open **Settings → Secrets and variables → Actions** and add:
   - `TELEGRAM_BOT_TOKEN`: the token from BotFather.
   - `TELEGRAM_CHANNEL_ID`: the channel username including the `@` (for example, `@your_channel`).

Never commit the bot token or put it in workflow YAML, logs, or issue comments. If it is exposed, revoke it with BotFather and replace the GitHub secret.

## What gets published

After the collection has passed validation and the generated `outputs` branch has been published (or the workflow confirms there are no output changes), the workflow sends one compact message containing links and entry counts for:

- `top.txt` — current-run full Xray proxy round-trip passes.
- `verified.txt` — current-run full Xray proxy round-trip passes.
- `top_discovery.txt` — broader candidates without a current-run full Xray pass.
- `everything.txt` — broad parsed collection.

The message includes a UTC timestamp and a reminder that public configurations are untrusted. It does **not** copy proxy URIs, credentials, or configuration bodies into Telegram; subscribers use the generated subscription URLs.

The publisher reads only generated files in the workspace. It does not change collection, node identity/deduplication, source priority, ranking, or verification behavior.

## Failure behavior and testing

- Manual smoke runs with a nonzero `source_limit` do not post.
- Failed collection, validation, or output publication prevents posting.
- Missing Telegram secrets cause a clear skip, allowing initial deployment before channel setup.
- Telegram API errors are non-blocking (`continue-on-error: true`): they do not turn a successful collection into a failed run.
- CI runs `python3 scripts/telegram_publish.py --self-test`; the self-test does not contact Telegram.

The initial version publishes once per successful production run. It does not yet maintain a separate Telegram message history or edit old posts.
