// FastNodes production collection scheduler.
// This Worker is intentionally separate from the FastNodes edge-verification Worker.
//
// Configure a Cloudflare Cron Trigger of */5 * * * * in the dashboard.
// The five-minute trigger is a retry/check cadence, not a five-minute collection cadence.
// GitHub Actions remains responsible for running and publishing the collection.
//
// Required Worker secret: GITHUB_TOKEN
// Scope it to rtwo2/FastNodes with Actions: Read and write.
// Never place the token in source code.

const OWNER = "rtwo2";
const REPOSITORY = "FastNodes";
const WORKFLOW_FILE = "collect.yml";
const API_BASE = "https://api.github.com";
const API_VERSION = "2026-03-10";

const ACTIVE_STATUSES = new Set([
  "queued",
  "in_progress",
  "requested",
  "waiting",
  "pending"
]);

async function githubRequest(fetchImpl, path, token, options = {}) {
  const response = await fetchImpl(API_BASE + path, {
    ...options,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: "Bearer " + token,
      "User-Agent": "FastNodes-Collection-Scheduler/1.0 (+https://github.com/rtwo2/FastNodes)",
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

export function createFastNodesCollectionScheduler(options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const now = options.now || (() => new Date());
  const logger = options.logger || console;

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

    // Do not dispatch while any main-branch collection is queued or running.
    const activeRun = runs.find(run => ACTIVE_STATUSES.has(run.status));
    if (activeRun) {
      logger.log(
        "[FastNodes] Skipping: collection #" + activeRun.run_number +
        " is " + activeRun.status + ". " + (activeRun.html_url || "")
      );
      return { status: "skipped-active", run: activeRun.run_number };
    }

    // Avoid another dispatch when a current-hour collection run is already visible in GitHub.
    // This also recognizes manual and code-push collection runs.
    const currentHourRun = runs.find(run => {
      const createdAt = Date.parse(run.created_at);
      return Number.isFinite(createdAt) &&
        createdAt >= hourStart &&
        createdAt < hourEnd;
    });

    if (currentHourRun) {
      logger.log(
        "[FastNodes] Skipping: collection #" + currentHourRun.run_number +
        " was already created during this UTC hour (" +
        currentHourRun.event + "). " + (currentHourRun.html_url || "")
      );
      return { status: "skipped-already-ran", run: currentHourRun.run_number };
    }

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

    logger.log(
      "[FastNodes] Production collection dispatched successfully. UTC hour: " +
      hourLabel + "."
    );

    return { status: "dispatched", utcHour: hourLabel };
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
          message: "Scheduler is deployed. Collection dispatches are controlled by its Cron Trigger."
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
