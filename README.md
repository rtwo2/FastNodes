<div align="center">

# FastNodes · Telegram State

### Durable queue, delivery history, and recovery records

**This branch is the persistence store for Telegram publishing. It is not the development branch, production workflow branch, or public subscription branch.**

FastNodes release **v1.1** · [Main repository](https://github.com/rtwo2/FastNodes) · [Telegram channel](https://t.me/fastnodes)

</div>

---

## Read this before using the branch

| Branch | Responsibility |
|---|---|
| [main](https://github.com/rtwo2/FastNodes/tree/main) | Current source code, tests, production workflows, and authoritative documentation |
| [outputs](https://github.com/rtwo2/FastNodes/tree/outputs) | Generated subscriptions, diagnostics, and published collection data |
| **telegram-state** | Durable Telegram queue, sent-message fingerprints, and recovery audit markers |

**Do not use telegram-state as a code or workflow ref. Do not merge it into main, rebase it onto main, reset it, or force-push it.**

This branch retains an older repository snapshot from when the state branch was created. That snapshot includes older copies of collector code, workflows, scripts, and documentation. They are not the current implementation. In particular, the old collect workflow and Telegram publisher on this branch predate the independent Telegram queue/publisher architecture.

Current production workflows explicitly check out and execute code from **main**. They use this branch only as a durable store for the files under state/. Treat main as the only source of truth for code and operational instructions.

---

## How the state is used

~~~mermaid
flowchart TD
    A["main · Collect Proxies"] --> B["Validate and publish output snapshot"]
    B --> C["Create immutable Telegram artifact"]
    C --> D["Append run reference to telegram-state queue"]
    D --> E["main · Publish Telegram configs"]
    E --> F["Validate run, attempt, output SHA, and artifact checksums"]
    F --> G["Send one eligible config per message"]
    G --> H["Checkpoint delivery fingerprints"]
    H --> I["Remove completed queue entries"]
    J["Manual recovery workflow on main"] --> K["Validate confirmed delivery count"]
    K --> L["Reconcile ledger without sending messages"]
~~~

The normal sequence is:

1. A successful **full production collection** publishes its generated output snapshot.
2. The collection workflow stores an immutable Telegram artifact for that exact run and adds a reference to the durable FIFO queue.
3. The independent publisher downloads the artifact for the queued run and attempt, validates its manifest and file checksums, and reads only that snapshot's verified.txt.
4. Each eligible configuration is sent as its own copyable Telegram message. No subscription file, CSV, album, or multi-configuration batch is posted.
5. The publisher records fingerprints after each confirmed message. A collection snapshot is removed from the queue only after that snapshot finishes successfully.

Smoke tests do not publish to Telegram. A successful no-op snapshot with no newly eligible configurations can still be acknowledged and removed from the queue.

---

## The three state files

Only these files are actively maintained by the current Telegram workflows.

| File | Purpose | Handling |
|---|---|---|
| **state/telegram-pending-collections-v1.txt** | FIFO references to immutable collection snapshots awaiting publication | Append by the collection dispatch job; remove only after a snapshot is fully processed |
| **state/telegram-posted-config-messages-v2.sha256** | Persistent delivery fingerprints used to prevent repeat posts | Preserve all rows; the publisher checkpoints after each confirmed message |
| **state/telegram-reconciled-deliveries-v1.txt** | Audit trail for manual reconciliation of already-confirmed Telegram posts | Append-only recovery records |

### 1. Pending collection queue

Each non-empty line uses this format:

~~~text
RUN_ID:ATTEMPT:OUTPUTS_SHA
~~~

- RUN_ID is a positive GitHub Actions collection run ID.
- ATTEMPT is the positive run-attempt number.
- OUTPUTS_SHA is the 40-character lowercase Git commit SHA published to outputs.

The queue preserves FIFO order. An identical duplicate entry is harmless; a conflicting output SHA for the same run and attempt is rejected.

A queue row is a pointer, not the configuration data itself. The publisher downloads the immutable artifact from the exact collection run and attempt. The manifest must match the queued run ID, attempt, and outputs commit. The SHA-256 checksums of verified.txt and diagnostics/verified-latency.csv must also match the manifest.

### 2. Posted-message ledger

The file telegram-posted-config-messages-v2.sha256 contains one lowercase 64-character SHA-256 fingerprint per line.

New successful deliveries record both:

- The SHA-256 digest of the exact configuration line.
- A semantic fingerprint of the normalized node identity.

The semantic identity is the same endpoint/authentication rule used by the collector:

**Normalized server/IP + remote port + secure authentication material.**

Protocol spelling, transport, TLS/SNI, path, display remarks, and non-authentication client settings do not create a second Telegram identity. This prevents formatting or connection-variant changes from reposting a node that was already delivered.

Older exact-link rows are retained for backward compatibility. The publisher also recognizes the former WireGuard fingerprint for exact historical links while migrating to canonical endpoint/auth fingerprints.

The ledger is sorted for stable storage; it is not a chronological event log. Its schema suffix (v2) identifies the ledger format, not the FastNodes product release.

### 3. Reconciliation audit

Each line in telegram-reconciled-deliveries-v1.txt records:

~~~text
RUN_ID:ATTEMPT:OUTPUTS_SHA:EXPECTED_MESSAGE_COUNT
~~~

A record is written only by the manual recovery workflow after it validates the immutable snapshot and confirms that the number of unrecorded identities is either exactly the operator-supplied expected count or zero (the idempotent already-reconciled case).

This file is an audit trail. Do not delete, edit, or reuse its entries.

---

## Delivery identity is separate from collector identity

The Telegram ledger prevents repeat messages. It does **not** participate in source selection or change the collector's catalogue.

FastNodes keeps the first valid source-list occurrence for each normalized server/IP + remote port + secure authentication identity. Later equivalent source entries may provide corroboration, but they do not replace the first winner or inherit its verification result.

Telegram uses that same node identity to avoid reposting equivalent configurations. Telegram delivery history is downstream bookkeeping; it cannot change the collector's identity, source priority, ranking, or verification evidence.

---

## Which workflows may write this branch?

All current automation is defined on **main**.

| Workflow on main | Role |
|---|---|
| [Collect Proxies](https://github.com/rtwo2/FastNodes/blob/main/.github/workflows/collect.yml) | After successful production collection and output publication, appends the immutable snapshot reference to the queue and dispatches the publisher |
| [Publish Telegram configs](https://github.com/rtwo2/FastNodes/blob/main/.github/workflows/telegram-publish.yml) | Serially drains the queue, validates artifacts, sends eligible messages, checkpoints the ledger, and removes completed queue entries |
| [Reconcile confirmed Telegram delivery](https://github.com/rtwo2/FastNodes/blob/main/.github/workflows/reconcile-telegram-delivery.yml) | Manual, non-sending recovery for a delivery already confirmed by Telegram but not fully persisted |

The publisher uses a single concurrency group. Multiple collection runs can enqueue while it is active; a subsequent drainer processes the remaining queue in FIFO order. State writes use fast-forward-only Git updates with retries so concurrent queue changes are not silently discarded.

### Credentials and protection

The branch does not contain Telegram bot tokens. Credentials belong in GitHub **Settings → Secrets and variables → Actions**:

- TELEGRAM_BOT_TOKEN — Telegram Bot API credential.
- TELEGRAM_CHANNEL_ID — destination channel identifier.
- TELEGRAM_STATE_TOKEN — repository-scoped token used by the current workflows for the protected state-branch update and workflow dispatch.

Never commit credential values or paste them into issues, logs, or documentation.

The active [telegram-state ruleset](https://github.com/rtwo2/FastNodes/rules/30348389) restricts branch updates to the owner bypass, prevents branch deletion and non-fast-forward changes, and requires linear history. The automation is designed to append state through ordinary fast-forward commits.

---

## Safe operating procedures

### Normal publishing

No manual state-file operation is needed. A successful full production collection enqueues its immutable snapshot and starts the publisher automatically.

To drain a queue manually, use **Publish Telegram configs** from the main ref:

[Open the publisher workflow](https://github.com/rtwo2/FastNodes/actions/workflows/telegram-publish.yml)

The publisher checks the queue and ledger itself. Do not copy queue entries into another branch or manually edit the ledger.

### When a publisher run fails

1. Open the failed [publisher run history](https://github.com/rtwo2/FastNodes/actions/workflows/telegram-publish.yml).
2. Inspect the logs to determine whether Telegram confirmed any messages and whether state persistence completed.
3. For an ordinary retry, run **Publish Telegram configs** on main. Confirmed messages are skipped using the saved ledger; unprocessed queue entries remain available.
4. Do not delete the queue entry merely to make the workflow appear clean.

An ambiguous Telegram network failure needs special care: Telegram may have accepted a message even when the runner did not receive a successful response. Inspect the log evidence before taking recovery action.

### When to use reconciliation

Use [Reconcile confirmed Telegram delivery](https://github.com/rtwo2/FastNodes/actions/workflows/reconcile-telegram-delivery.yml) only when the logs prove that Telegram confirmed a known number of messages but the corresponding ledger/queue state was not fully persisted.

The workflow requires the exact collection run ID and expected number of newly confirmed messages. It validates the immutable artifact, reconciles only the expected identities, writes an audit marker, and removes only that queue entry.

**The recovery workflow never calls Telegram and never sends messages.** It is not a normal retry mechanism. Never guess the expected count.

---

## Do not do these things

- Do not delete, truncate, regenerate, or manually edit the delivery ledger.
- Do not manually clear the pending queue or remove an entry before confirming it was processed.
- Do not rewrite or remove reconciliation markers.
- Do not force-push, reset, rebase, or delete this branch.
- Do not run the old workflow or publisher copies stored in this branch.
- Do not merge telegram-state into main or use it as the base for development work.
- Do not change node identity or source-priority behavior as part of Telegram delivery maintenance.

A missing, empty, unreadable, or malformed ledger is a fail-closed condition. Do not replace it with an empty file; investigate the state history and restore the correct branch data first.

---

## Current documentation and source of truth

For all current behavior, use the matching files on main:

- [Project README](https://github.com/rtwo2/FastNodes/blob/main/README.md)
- [Telegram publishing operations guide](https://github.com/rtwo2/FastNodes/blob/main/docs/TELEGRAM-PUBLISHING.md)
- [Queue and immutable-manifest validator](https://github.com/rtwo2/FastNodes/blob/main/scripts/telegram_queue.py)
- [Telegram publisher and semantic deduplication](https://github.com/rtwo2/FastNodes/blob/main/scripts/telegram_publish.py)
- [Non-sending recovery utility](https://github.com/rtwo2/FastNodes/blob/main/scripts/reconcile_telegram_delivery.py)
- [Collection Actions](https://github.com/rtwo2/FastNodes/actions)

Public subscription feeds are on the separate [outputs branch](https://github.com/rtwo2/FastNodes/tree/outputs/sub). They do not belong in this branch.

---

<div align="center">

**FastNodes v1.1 · Telegram state branch**

<sub>Durable delivery history. Immutable queue. No duplicate sends.</sub>

</div>
