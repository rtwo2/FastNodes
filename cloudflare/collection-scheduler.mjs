// FastNodes production collection scheduler.
// This Worker is intentionally separate from the FastNodes edge-verification Worker.
//
// Configure a Cloudflare Cron Trigger of */5 * * * * in the dashboard.
// The five-minute trigger is a check/retry cadence, not a five-minute collection cadence.
// GitHub Actions remains responsible for running and publishing the collection.
//
// Required Worker secret: GITHUB_TOKEN
// Scope it to rtwo2/FastNodes with Actions: Read and write.
// Never place the token in source code.

const OWNER = "rtwo2";
const REPOSITORY = "FastNodes";
const WORKFLOW_FILE = "collect.yml";
const API_BASE = "https://api.github.com";
const FASTNODES_VERSION = "v1.1";
const API_VERSION = "2026-03-10";
const MAX_PRODUCTION_ATTEMPTS_PER_UTC_HOUR = 3; // Initial run plus at most two retries.
const PRODUCTION_RUN_TITLE = "PRODUCTION COLLECTION";
const SMOKE_RUN_TITLE_PREFIX = "SMOKE TEST";

const ACTIVE_STATUSES = new Set([
  "queued",
  "in_progress",
  "requested",
  "waiting",
  "pending"
]);
const RETRYABLE_CONCLUSIONS = new Set([
  "failure",
  "timed_out",
  "cancelled",
  "startup_failure",
  "action_required"
]);

function isProductionRun(run) {
  if (run?.event === "push") return true;
  if (run?.event !== "workflow_dispatch") return false;

  // New runs receive an explicit run-name in collect.yml, so a smoke run is
  // never mistaken for a scheduled production collection. Treat legacy
  // workflow_dispatch runs without a marker as production during migration:
  // their source_limit input is not exposed by the workflow-runs list API.
  const title = String(run?.display_title || "").trim().toUpperCase();
  if (title.startsWith(SMOKE_RUN_TITLE_PREFIX)) return false;
  if (title === PRODUCTION_RUN_TITLE) return true;
  return true;
}

async function githubRequest(fetchImpl, path, token, options = {}) {
  const response = await fetchImpl(API_BASE + path, {
    ...options,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: "Bearer " + token,
      "User-Agent": `FastNodes-Collection-Scheduler/${FASTNODES_VERSION} (+https://github.com/rtwo2/FastNodes)`,
      "X-GitHub-Api-Version": API_VERSION,
      ...(options.headers || {})
    }
  });

  const responseText = await response.text();
  let data = null;

  if (responseText) {
    try {
      data = JSON.parse(responseText);
    } catch {
      data = { message: responseText };
    }
  }

  if (!response.ok) {
    throw new Error(
      "GitHub API " + response.status + ": " +
      (data?.message || response.statusText)
    );
  }

  return data;
}


// Cloudflare Durable Object: serializes the check/dispatch critical section.
// SQLite-backed storage plus blockConcurrencyWhile makes the lease claim atomic
// across Worker isolates and overlapping Cron invocations.
export class SchedulerLeaseDO {
  constructor(ctx) {
    this.ctx = ctx;
  }

  async fetch(request) {
    if (request.method !== "POST")
      return new Response("Method not allowed", { status: 405, headers: { Allow: "POST" } });

    let input;
    try {
      input = await request.json();
    } catch {
      return Response.json({ error: "bad lease request" }, { status: 400 });
    }

    return this.ctx.blockConcurrencyWhile(async () => {
      const nowMs = Number(input?.nowMs);
      const token = typeof input?.token === "string" ? input.token : "";
      if (!Number.isFinite(nowMs) || !token || token.length > 128)
        return Response.json({ error: "invalid lease request" }, { status: 400 });

      const key = "dispatch-lease";
      const current = await this.ctx.storage.get(key);

      if (input.action === "claim") {
        if (current && Number(current.untilMs) > nowMs) {
          return Response.json({
            acquired: false,
            retryAfterMs: Math.max(0, Number(current.untilMs) - nowMs)
          });
        }

        const leaseMs = Math.min(240_000, Math.max(30_000, Number(input.leaseMs) || 240_000));
        const untilMs = nowMs + leaseMs;
        await this.ctx.storage.put(key, { token, untilMs, state: "checking" });
        return Response.json({ acquired: true, untilMs });
      }

      if (!current || current.token !== token)
        return Response.json({ error: "lease ownership lost" }, { status: 409 });

      if (input.action === "complete") {
        const cooldownMs = Math.min(240_000, Math.max(30_000, Number(input.cooldownMs) || 240_000));
        const untilMs = nowMs + cooldownMs;
        await this.ctx.storage.put(key, { token: null, untilMs, state: "dispatched" });
        return Response.json({ released: true, cooldownUntilMs: untilMs });
      }

      if (input.action === "release") {
        await this.ctx.storage.delete(key);
        return Response.json({ released: true });
      }

      return Response.json({ error: "unknown lease action" }, { status: 400 });
    });
  }
}

export function createFastNodesCollectionScheduler(options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const now = options.now || (() => new Date());
  const logger = options.logger || console;
  const leaseNamespace = options.leaseNamespace || null;
  const randomUUID = options.randomUUID || (() => globalThis.crypto.randomUUID());
  const leaseDurationMs = 240_000;
  const dispatchCooldownMs = 240_000;

  async function scheduled(controller, env) {
    const token = env?.GITHUB_TOKEN?.trim();

    if (!token) {
      throw new Error("Missing GITHUB_TOKEN Worker secret.");
    }

    const currentTime = new Date(now());
    if (!Number.isFinite(currentTime.getTime())) {
      throw new Error("Scheduler clock returned an invalid date.");
    }

    const hourStart = Date.UTC(
      currentTime.getUTCFullYear(),
      currentTime.getUTCMonth(),
      currentTime.getUTCDate(),
      currentTime.getUTCHours()
    );
    const hourEnd = hourStart + 60 * 60 * 1000;
    const hourLabel = new Date(hourStart).toISOString();
    const scheduledAt = Number.isFinite(controller?.scheduledTime)
      ? new Date(controller.scheduledTime).toISOString()
      : "unknown";

    const namespace = env?.SCHEDULER_LEASE || leaseNamespace;
    if (!namespace || typeof namespace.idFromName !== "function" || typeof namespace.get !== "function") {
      throw new Error("Missing SCHEDULER_LEASE Durable Object binding.");
    }

    const leaseStub = namespace.get(namespace.idFromName("fastnodes-collection-scheduler-v1"));
    const leaseToken = randomUUID();
    const claimResponse = await leaseStub.fetch("https://scheduler-lease/claim", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "claim",
        token: leaseToken,
        nowMs: currentTime.getTime(),
        leaseMs: leaseDurationMs
      })
    });
    if (!claimResponse.ok)
      throw new Error("Scheduler lease claim failed with HTTP " + claimResponse.status + ".");
    const claim = await claimResponse.json();
    if (claim?.acquired !== true) {
      logger.log("[FastNodes] Skipping: another scheduler invocation owns the dispatch lease.");
      return { status: "skipped-lease-busy", retryAfterMs: claim?.retryAfterMs ?? null, utcHour: hourLabel };
    }

    let dispatchMayHaveBeenAccepted = false;
    try {
      logger.log(
      "[FastNodes] Scheduler check. UTC hour: " + hourLabel +
      "; Cron: " + (controller?.cron || "unknown") +
      "; scheduled at: " + scheduledAt
    );

      const result = await githubRequest(
      fetchImpl,
      "/repos/" + OWNER + "/" + REPOSITORY +
        "/actions/workflows/" + WORKFLOW_FILE +
        "/runs?branch=main&per_page=100",
      token
    );

    const runs = result?.workflow_runs;
    if (!Array.isArray(runs)) {
      throw new Error("GitHub returned an invalid workflow-runs response.");
    }

    // Smoke tests are intentionally excluded: an active or completed bounded
    // smoke run must never suppress the hourly full production collection.
    const productionRuns = runs.filter(isProductionRun);

    // Do not overlap any active production run, even if it started in a
    // previous UTC hour. Active smoke tests are deliberately ignored.
    const activeRun = productionRuns.find(run => ACTIVE_STATUSES.has(run.status));
    if (activeRun) {
      logger.log(
        "[FastNodes] Skipping: production collection #" + activeRun.run_number +
        " is " + activeRun.status + ". " + (activeRun.html_url || "")
      );
      return { status: "skipped-active", run: activeRun.run_number };
    }

    const currentHourRuns = productionRuns.filter(run => {
      const createdAt = Date.parse(run.created_at);
      return Number.isFinite(createdAt) &&
        createdAt >= hourStart &&
        createdAt < hourEnd;
    }).sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at));

    const latestRun = currentHourRuns[0];

    // The latest production attempt determines whether this UTC hour is done.
    // A failed later run must still be retryable even if an earlier run succeeded.
    if (latestRun?.conclusion === "success") {
      logger.log(
        "[FastNodes] Skipping: latest production collection #" + latestRun.run_number +
        " succeeded during this UTC hour. " + (latestRun.html_url || "")
      );
      return { status: "skipped-already-succeeded", run: latestRun.run_number };
    }

    const attemptsUsed = currentHourRuns.length;
    if (attemptsUsed >= MAX_PRODUCTION_ATTEMPTS_PER_UTC_HOUR) {
      logger.log(
        "[FastNodes] Retry limit reached for " + hourLabel + ": " +
        attemptsUsed + "/" + MAX_PRODUCTION_ATTEMPTS_PER_UTC_HOUR +
        " production attempts. Waiting for the next UTC hour."
      );
      return {
        status: "skipped-retry-limit",
        attempts: attemptsUsed,
        maxAttempts: MAX_PRODUCTION_ATTEMPTS_PER_UTC_HOUR,
        utcHour: hourLabel
      };
    }

    if (latestRun && !RETRYABLE_CONCLUSIONS.has(latestRun.conclusion)) {
      logger.log(
        "[FastNodes] Skipping: latest production run #" + latestRun.run_number +
        " has non-retryable conclusion " + String(latestRun.conclusion) + "."
      );
      return {
        status: "skipped-nonretryable",
        run: latestRun.run_number,
        conclusion: latestRun.conclusion
      };
    }

    // Set this before sending the request: a connection reset can happen after
    // GitHub accepted the dispatch but before this Worker received its response.
    // In that ambiguous case retain the cooldown instead of releasing the lease
    // and risking a duplicate collection.
    dispatchMayHaveBeenAccepted = true;

    // source_limit=0 is the full production collection and publication path.
    await githubRequest(
      fetchImpl,
      "/repos/" + OWNER + "/" + REPOSITORY +
        "/actions/workflows/" + WORKFLOW_FILE + "/dispatches",
      token,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          ref: "main",
          inputs: {
            source_limit: "0"
          }
        })
      }
    );

    const attempt = attemptsUsed + 1;
    const status = attemptsUsed > 0 ? "retry-dispatched" : "dispatched";
    logger.log(
      "[FastNodes] " + (attemptsUsed > 0 ? "Production retry" : "Production collection") +
      " dispatched successfully. Attempt " + attempt + "/" +
      MAX_PRODUCTION_ATTEMPTS_PER_UTC_HOUR + ". UTC hour: " + hourLabel + "."
    );

      return {
        status,
        attempt,
        maxAttempts: MAX_PRODUCTION_ATTEMPTS_PER_UTC_HOUR,
        previousRun: latestRun?.run_number ?? null,
        utcHour: hourLabel
      };
    } finally {
      try {
        await leaseStub.fetch("https://scheduler-lease/" +
          (dispatchMayHaveBeenAccepted ? "complete" : "release"), {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            action: dispatchMayHaveBeenAccepted ? "complete" : "release",
            token: leaseToken,
            nowMs: new Date(now()).getTime(),
            cooldownMs: dispatchCooldownMs
          })
        });
      } catch (error) {
        logger.error("[FastNodes] Could not finalize scheduler lease:", error);
        // An expired lease is self-healing; never mask the collection decision
        // because a best-effort lease release failed.
      }
    }
  }

  return {
    async fetch(request) {
      if (request.method !== "GET") {
        return new Response("Method not allowed", {
          status: 405,
          headers: { Allow: "GET" }
        });
      }

      return Response.json(
        {
          ok: true,
          service: "FastNodes collection scheduler",
          repository: OWNER + "/" + REPOSITORY,
          workflow: WORKFLOW_FILE,
          mode: "Cron-only",
          retryPolicy: "One initial production run plus at most two retries per UTC hour",
          duplicateProtection: "Atomic Durable Object lease plus GitHub workflow-run inspection",
          message: "Scheduler dispatches are controlled by its Cron Trigger."
        },
        {
          headers: {
            "Cache-Control": "no-store"
          }
        }
      );
    },

    scheduled
  };
}

export default createFastNodesCollectionScheduler();
