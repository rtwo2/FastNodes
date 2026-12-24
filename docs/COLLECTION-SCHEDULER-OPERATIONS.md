# FastNodes collection scheduler

## Purpose and separation

The collection scheduler is a dedicated Cloudflare Worker named
**fastnodes-collection-scheduler**. It triggers the production GitHub Actions
workflow on an hourly target, with five-minute checks to recover from a missed
or temporarily failed dispatch attempt. A bounded retry policy allows at most
three production attempts in one UTC hour (the initial attempt plus two retries).

This is separate from the existing FastNodes edge-verification Worker
(v1.1). Do not rename, redeploy, or change the edge-verification Worker,
its route, its AUTH secret, or its existing Wrangler configuration when
operating the collection scheduler.

The scheduler identifies itself as `FastNodes-Collection-Scheduler/v1.1`, aligned with the FastNodes product release. The GitHub API compatibility date is a separate upstream API version.

The canonical readable Worker source is
[`cloudflare/collection-scheduler.mjs`](../cloudflare/collection-scheduler.mjs).
A compiled/minified dashboard export should be treated as a deployment artifact, not
as a second source of truth. The user-provided scheduler export was compared with this
source and the scheduler tests; its lease, production-run inspection, retry budget and
ambiguous-dispatch cooldown match the maintained implementation. No scheduler source
change or redeployment is required by the 24 December review.

The scheduler does not collect proxies itself. GitHub Actions continues to
build, test, collect, validate, and publish the feeds.

## Cloudflare setup

Create or use the dedicated Worker named **fastnodes-collection-scheduler**.
Deploy from the repository-managed configuration
`cloudflare/scheduler-wrangler.toml`, which declares the Cron Trigger and the
SQLite-backed `SchedulerLeaseDO` migration. Do not copy only the JavaScript
file into the dashboard editor after this migration: the Durable Object
binding and migration must be deployed with the Worker configuration.

Add one Worker secret:

- Name: GITHUB_TOKEN
- Value: a fine-grained GitHub Personal Access Token
- Resource owner: rtwo2
- Repository access: only FastNodes
- Repository permission: Actions, Read and write

Never put the token in source code, a checked-in file, a URL, or a chat.
Choose a token expiration that can be monitored and rotate it before expiry.

The Worker does not need a custom domain, DNS record, route, or second
Cloudflare account. Its public GET endpoint is only a health check; it does
not trigger a collection.

**Production review, 23 December 2026:** the scheduler deployment workflow completed successfully and the latest full production collection completed with successful outputs and Telegram publication. No scheduler redeployment or dashboard change is required as part of this review.

## Cron Trigger

The Cron Trigger is declared in `cloudflare/scheduler-wrangler.toml`:

    */5 * * * *

Deploying the configuration applies the trigger. Cloudflare Cron uses UTC. This
runs a scheduler check every five minutes;
it does NOT run the proxy collection every five minutes. The worker distinguishes
production and smoke-test workflow runs using their explicit GitHub run names.
Smoke tests are never included in the production cadence/retry calculation.

Do not add this Cron Trigger to the existing edge-verification Worker. The
scheduler configuration is separate from the edge Worker's
`cloudflare/wrangler.toml`.

## Dispatch and duplicate protection

Every scheduled invocation first claims a lease from the singleton
`SchedulerLeaseDO`. The Durable Object serializes overlapping Cron invocations
across Worker isolates. A claim expires after four minutes if the invocation
crashes; ordinary skip/error paths release it immediately. Once a dispatch POST
begins, the four-minute cooldown is retained even when the response is lost or
ambiguous: GitHub may have accepted the request before the connection failed.
The cooldown starts when the POST finishes, covering GitHub's workflow-run
listing propagation window. The five-minute Cron cadence then gives the next
check a fresh opportunity to observe the new run.

The lease is a concurrency guard, not a replacement for the existing GitHub
run inspection. GitHub run status, current-hour success checks and the three
attempt budget remain authoritative.

At each invocation the Worker:

1. Reads the latest 100 runs of the collect.yml workflow on main.
2. Identifies production runs by the `PRODUCTION COLLECTION` run name and
   ignores `SMOKE TEST (...)` runs. Legacy unmarked manual runs are treated
   as production during migration, which fails safe against duplicate dispatch.
3. Skips dispatch while any production run is queued, requested, waiting,
   pending, or in progress, including a production run from an earlier UTC hour.
4. Skips dispatch when a production run has succeeded during the current UTC hour.
5. If the current hour contains only retryable failed production attempts,
   dispatches another full run while the hourly attempt budget remains.
6. Otherwise dispatches collect.yml on main with source_limit set to 0,
   which selects the full production collection and publication path.

A failed API request throws an error and appears as a failed Worker
invocation. A later five-minute check can try again. A successful dispatch
is followed by a GitHub run that the next check can observe.

### Bounded retries

The hourly limit is **three production attempts total**: one initial collection
plus at most two retries. Failure, timeout, cancellation, startup failure and
action-required conclusions may be retried. A successful run satisfies the
current UTC hour; an active production run blocks overlapping work; and after
three failed attempts the scheduler waits for the next UTC hour. A failed
production attempt from a previous hour does not consume the new hour's budget.

Smoke tests use a unique GitHub Actions concurrency group based on their run
ID. They cannot occupy the production collection concurrency slot or leave a
pending smoke run that supersedes the hourly production dispatch. The
Cloudflare scheduler also ignores their active/completed runs when deciding
whether production is due.

If an existing production run from an earlier hour is still active, it blocks
another production dispatch until it finishes. If that run fails, the next
five-minute check can retry in the current hour subject to the three-attempt
limit.

## Safe cutover sequence

1. Confirm the dedicated scheduler Worker has its existing `GITHUB_TOKEN`
   secret, scoped to Actions: Read and write for FastNodes.
2. Merge the repository change so the SQLite Durable Object class, Wrangler
   migration and scheduler Cron configuration are on `main`. Keep GitHub's
   own schedule event disabled.
3. Add `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` to repository
   settings, then run `Deploy Cloudflare Workers` with scheduler deployment
   enabled and edge Worker deployment disabled. The Wrangler config deploys
   the existing scheduler service, its SQLite migration and the five-minute
   Cron trigger together.
4. Check Cloudflare Worker invocation logs and GitHub Actions. The resulting
   production run should have event `workflow_dispatch` and source_limit 0.
5. Confirm the run completes and the outputs branch is updated successfully.

Do not activate the Cloudflare Cron Trigger while the old GitHub schedule
is still enabled. During a deliberate temporary overlap the scheduler's
current-hour run check reduces duplicates, but the clean cutover is to remove
the old schedule first.

## Ongoing checks

- Review Worker invocation logs for missing-token, authentication, rate-limit,
  or GitHub API errors.
- Check GitHub Actions for one successful production collection per UTC
  hour. Up to two additional production attempts may appear in an hour when
  preceding attempts fail; smoke tests are separate and do not count.
- Remember that Cloudflare Cron and GitHub Actions are managed services;
  neither should be treated as a hard real-time scheduler.
- Rotate GITHUB_TOKEN before its expiration and update the Worker secret.
- If a collection is needed immediately, use GitHub Actions and manually
  dispatch Collect Proxies with source_limit 0. The scheduler will recognize
  that run and avoid dispatching another one in the same UTC hour.


## Repository-managed deployment and permissions

The GitHub workflow `.github/workflows/deploy-cloudflare-workers.yml` deploys
the scheduler using pinned Wrangler 4.176.2. Configure:

- Repository secret `CLOUDFLARE_API_TOKEN`: a Cloudflare Workers Editor token
  scoped to the existing scheduler Worker (and the edge Worker only when that
  optional deployment is selected).
- Repository variable `CLOUDFLARE_ACCOUNT_ID`: the Cloudflare account ID.
- Repository variable `CLOUDFLARE_EDGE_WORKER_NAME`: the exact existing
  edge-Worker service name, only for an explicitly confirmed edge replacement.

The existing Cloudflare `GITHUB_TOKEN` scheduler secret and edge Worker
`AUTH` secret are not rewritten by the deployment workflow. The edge Worker
deployment is disabled by default and requires explicit confirmation before
replacement. An earlier 23 December log reported `v3.5.0`, but production run
#1596 on 24 December reported the supported `v1.1` label. Check the latest
collection log and inspect the existing service before any replacement.

The collection workflow uses least-privilege job permissions. `Collect`
has read-only `contents`; `PublishOutputs` and `DispatchTelegram` retain
read-only GITHUB_TOKEN permissions and use distinct fine-grained owner PATs for
their branch writes.

Add these repository secrets (resource access limited to FastNodes):
- `OUTPUTS_PUBLISH_TOKEN`: Contents read/write only.
- `TELEGRAM_STATE_TOKEN`: Contents read/write and Actions read/write.
- `REPOSITORY_ADMIN_TOKEN`: Administration read/write, used only by the
  ruleset setup workflow.

The ruleset workflow uses the repository owner's User identity as the only
bypass actor, which is supported on personal-account repositories. The
outputs publisher's PAT uses force-with-lease and the Telegram queue PAT uses
fast-forward-only pushes. The owner can still bypass both rulesets; the code
path for Telegram itself does not request force updates.
