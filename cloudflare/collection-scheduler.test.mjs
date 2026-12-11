import test from "node:test";
import assert from "node:assert/strict";

import { createFastNodesCollectionScheduler } from "./collection-scheduler.mjs";

const NOW = "2026-12-11T09:18:00.000Z";
const QUIET_LOGGER = { log() {} };

function jsonResponse(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

function createScheduler(fetchImpl, now = NOW) {
  return createFastNodesCollectionScheduler({
    fetchImpl,
    now: () => new Date(now),
    logger: QUIET_LOGGER
  });
}

function controller() {
  return {
    cron: "*/5 * * * *",
    scheduledTime: Date.parse(NOW)
  };
}

test("GET health endpoint reports the scheduler without dispatching", async () => {
  let fetchCalls = 0;
  const scheduler = createScheduler(async () => {
    fetchCalls++;
    throw new Error("Health endpoint must not call GitHub.");
  });

  const response = await scheduler.fetch(
    new Request("https://scheduler.example.workers.dev/")
  );
  const data = await response.json();

  assert.equal(response.status, 200);
  assert.equal(data.ok, true);
  assert.equal(data.repository, "rtwo2/FastNodes");
  assert.equal(data.workflow, "collect.yml");
  assert.equal(fetchCalls, 0);
});

test("non-GET health requests are rejected", async () => {
  const scheduler = createScheduler(async () => {
    throw new Error("Unexpected GitHub request.");
  });

  const response = await scheduler.fetch(
    new Request("https://scheduler.example.workers.dev/", { method: "POST" })
  );

  assert.equal(response.status, 405);
  assert.equal(response.headers.get("Allow"), "GET");
});

test("scheduled handler requires the GitHub token secret", async () => {
  const scheduler = createScheduler(async () => {
    throw new Error("GitHub must not be called without a token.");
  });

  await assert.rejects(
    scheduler.scheduled(controller(), {}),
    /Missing GITHUB_TOKEN/
  );
});

test("active collection run prevents dispatch", async () => {
  const calls = [];
  const scheduler = createScheduler(async (url, options = {}) => {
    calls.push({ url, options });
    return jsonResponse({
      workflow_runs: [{
        run_number: 71,
        status: "in_progress",
        created_at: "2026-12-11T08:55:00Z",
        html_url: "https://github.com/rtwo2/FastNodes/actions/runs/71"
      }]
    });
  });

  const result = await scheduler.scheduled(controller(), {
    GITHUB_TOKEN: "test-token"
  });

  assert.equal(result.status, "skipped-active");
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /actions\/workflows\/collect\.yml\/runs/);
});

test("a run already created in the current UTC hour prevents another dispatch", async () => {
  const calls = [];
  const scheduler = createScheduler(async (url, options = {}) => {
    calls.push({ url, options });
    return jsonResponse({
      workflow_runs: [{
        run_number: 72,
        status: "completed",
        event: "workflow_dispatch",
        created_at: "2026-12-11T09:02:00Z",
        html_url: "https://github.com/rtwo2/FastNodes/actions/runs/72"
      }]
    });
  });

  const result = await scheduler.scheduled(controller(), {
    GITHUB_TOKEN: "test-token"
  });

  assert.equal(result.status, "skipped-already-ran");
  assert.equal(calls.length, 1);
});

test("a completed run from the previous UTC hour does not block dispatch", async () => {
  const calls = [];
  const scheduler = createScheduler(async (url, options = {}) => {
    calls.push({ url, options });
    if (options.method === "POST") {
      return new Response(null, { status: 204 });
    }

    return jsonResponse({
      workflow_runs: [{
        run_number: 73,
        status: "completed",
        event: "schedule",
        created_at: "2026-12-11T08:58:00Z"
      }]
    });
  });

  const result = await scheduler.scheduled(controller(), {
    GITHUB_TOKEN: "test-token"
  });

  assert.equal(result.status, "dispatched");
  assert.equal(calls.length, 2);
  assert.equal(calls[1].options.method, "POST");
});

test("dispatch requests a full production collection on main", async () => {
  const calls = [];
  const scheduler = createScheduler(async (url, options = {}) => {
    calls.push({ url, options });
    if (options.method === "POST") {
      return new Response(null, { status: 204 });
    }

    return jsonResponse({ workflow_runs: [] });
  });

  const result = await scheduler.scheduled(controller(), {
    GITHUB_TOKEN: "secret-value"
  });

  assert.equal(result.status, "dispatched");
  assert.equal(calls.length, 2);

  const getHeaders = calls[0].options.headers;
  assert.equal(getHeaders.Authorization, "Bearer secret-value");
  assert.equal(getHeaders.Accept, "application/vnd.github+json");
  assert.equal(getHeaders["User-Agent"], "FastNodes-Collection-Scheduler/1.0 (+https://github.com/rtwo2/FastNodes)");
  assert.equal(calls[0].options.method, undefined);

  const dispatch = calls[1];
  assert.match(dispatch.url, /actions\/workflows\/collect\.yml\/dispatches$/);
  assert.equal(dispatch.options.method, "POST");
  assert.equal(
    dispatch.options.headers["Content-Type"],
    "application/json"
  );
  assert.equal(dispatch.options.headers["User-Agent"], "FastNodes-Collection-Scheduler/1.0 (+https://github.com/rtwo2/FastNodes)");
  assert.deepEqual(JSON.parse(dispatch.options.body), {
    ref: "main",
    inputs: { source_limit: "0" }
  });
});

test("GitHub API errors fail the scheduled invocation instead of being treated as success", async () => {
  const scheduler = createScheduler(async () =>
    jsonResponse({ message: "Bad credentials" }, 401)
  );

  await assert.rejects(
    scheduler.scheduled(controller(), { GITHUB_TOKEN: "invalid-token" }),
    /GitHub API 401: Bad credentials/
  );
});

test("malformed workflow-runs responses fail closed", async () => {
  const scheduler = createScheduler(async () => jsonResponse({ unexpected: [] }));

  await assert.rejects(
    scheduler.scheduled(controller(), { GITHUB_TOKEN: "test-token" }),
    /invalid workflow-runs response/
  );
});
