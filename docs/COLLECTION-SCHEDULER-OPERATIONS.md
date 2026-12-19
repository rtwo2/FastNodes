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

The scheduler does not collect proxies itself. GitHub Actions continues to
build, test, collect, validate, and publish the feeds.

## Cloudflare setup

Create or use the dedicated Worker named **fastnodes-collection-scheduler**.
Deploy the source from cloudflare/collection-scheduler.mjs.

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

## Cron Trigger

After the GitHub schedule has been removed from collect.yml, configure this
Cron Trigger on the collection scheduler Worker in the Cloudflare dashboard:

    */5 * * * *

Cloudflare Cron uses UTC. This runs a scheduler check every five minutes;
it does NOT run the proxy collection every five minutes. The worker distinguishes
production and smoke-test workflow runs using their explicit GitHub run names.
Smoke tests are never included in the production cadence/retry calculation.

Do not add this Cron Trigger to the existing edge-verification Worker.
Manage this dashboard-created trigger in the dashboard unless the deployment
method is deliberately migrated to Wrangler. Do not add it to the edge
Worker's cloudflare/wrangler.toml.

## Dispatch and duplicate protection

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

1. Deploy the dedicated Worker and add GITHUB_TOKEN, but leave its Cron
   Trigger unset.
2. Merge the repository change that removes only the GitHub Actions
   schedule event. The workflow_dispatch trigger remains available, and
   the push trigger for ProxyCollector source changes remains available.
3. Add the */5 * * * * Cron Trigger to fastnodes-collection-scheduler.
4. Check Cloudflare Worker invocation logs and GitHub Actions. The resulting
   production run should have event workflow_dispatch and source_limit 0.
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
