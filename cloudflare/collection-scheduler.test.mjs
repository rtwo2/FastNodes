import test from "node:test";
import assert from "node:assert/strict";

import { createFastNodesCollectionScheduler, SchedulerLeaseDO } from "./collection-scheduler.mjs";

const NOW = "2026-12-11T09:18:00.000Z";
const QUIET_LOGGER = { log() {} };
const PRODUCTION = "PRODUCTION COLLECTION";
const SMOKE = "SMOKE TEST (5 SOURCES)";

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
    logger: QUIET_LOGGER,
    leaseNamespace: createLeaseNamespace(),
    randomUUID: (() => { let index = 0; return () => "scheduler-test-lease-" + (++index); })()
  });
}

class MemoryStorage {
  constructor() { this.values = new Map(); }
  async get(key) { return this.values.get(key); }
  async put(key, value) { this.values.set(key, structuredClone(value)); }
  async delete(key) { return this.values.delete(key); }
}

function createLeaseNamespace() {
  const storage = new MemoryStorage();
  let active = Promise.resolve();
  const state = {
    storage,
    blockConcurrencyWhile(callback) {
      const previous = active;
      let release;
      active = new Promise(resolve => { release = resolve; });
      return previous.then(callback).finally(release);
    }
  };
  const lease = new SchedulerLeaseDO(state, {});
  const stub = { fetch: (url, init) => lease.fetch(new Request(url, init)) };
  return { idFromName: name => name, get: () => stub, storage };
}



function controller() {
  return {
    cron: "*/5 * * * *",
    scheduledTime: Date.parse(NOW)
  };
}

function productionRun(overrides = {}) {
  return {
    run_number: 71,
    event: "workflow_dispatch",
    display_title: PRODUCTION,
    status: "completed",
    conclusion: "success",
    created_at: "2026-12-11T09:02:00Z",
    html_url: "https://github.com/rtwo2/FastNodes/actions/runs/71",
    ...overrides
  };
}

function smokeRun(overrides = {}) {
  return {
    run_number: 70,
    event: "workflow_dispatch",
    display_title: SMOKE,
    status: "completed",
    conclusion: "success",
    created_at: "2026-12-11T09:02:00Z",
    html_url: "https://github.com/rtwo2/FastNodes/actions/runs/70",
    ...overrides
  };
}

async function invokeWithRuns(workflowRuns) {
  const calls = [];
  const scheduler = createScheduler(async (url, options = {}) => {
    calls.push({ url, options });
    if (options.method === "POST") return new Response(null, { status: 204 });
    return jsonResponse({ workflow_runs: workflowRuns });
  });
  const result = await scheduler.scheduled(controller(), { GITHUB_TOKEN: "test-token" });
  return { result, calls, scheduler };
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
  assert.match(data.retryPolicy, /at most two retries per UTC hour/);
  assert.match(data.duplicateProtection, /Durable Object lease/);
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

test("simultaneous cron invocations cannot both pass the dispatch critical section", async () => {
  let releaseRead;
  const readGate = new Promise(resolve => { releaseRead = resolve; });
  let readCount = 0;
  let postCount = 0;
  const scheduler = createScheduler(async (url, options = {}) => {
    if (options.method === "POST") {
      postCount++;
      return new Response(null, { status: 204 });
    }
    readCount++;
    await readGate;
    return jsonResponse({ workflow_runs: [] });
  });

  const first = scheduler.scheduled(controller(), { GITHUB_TOKEN: "test-token" });
  await new Promise(resolve => setTimeout(resolve, 0));
  const second = await scheduler.scheduled(controller(), { GITHUB_TOKEN: "test-token" });
  assert.equal(second.status, "skipped-lease-busy");
  assert.equal(readCount, 1);
  releaseRead();
  const firstResult = await first;
  assert.equal(firstResult.status, "dispatched");
  assert.equal(postCount, 1);
});

test("successful dispatch holds a cooldown while GitHub run listing catches up", async () => {
  const { result, calls, scheduler } = await invokeWithRuns([]);
  assert.equal(result.status, "dispatched");
  const second = await scheduler.scheduled(controller(), { GITHUB_TOKEN: "test-token" });
  assert.equal(second.status, "skipped-lease-busy");
  assert.equal(calls.filter(call => call.options.method === "POST").length, 1);
});

test("active production collection prevents overlapping dispatch across UTC hours", async () => {
  const { result, calls } = await invokeWithRuns([
    productionRun({
      status: "in_progress",
      conclusion: null,
      created_at: "2026-12-11T08:55:00Z"
    })
  ]);

  assert.equal(result.status, "skipped-active");
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /actions\/workflows\/collect\.yml\/runs/);
});

test("an active smoke test never suppresses the hourly production collection", async () => {
  const { result, calls } = await invokeWithRuns([
    smokeRun({
      status: "in_progress",
      conclusion: null
    })
  ]);

  assert.equal(result.status, "dispatched");
  assert.equal(calls.length, 2);
  assert.equal(calls[1].options.method, "POST");
});

test("a completed smoke test never suppresses the hourly production collection", async () => {
  const { result, calls } = await invokeWithRuns([smokeRun()]);

  assert.equal(result.status, "dispatched");
  assert.equal(calls.length, 2);
});

test("a successful production run in the current UTC hour prevents another dispatch", async () => {
  const { result, calls } = await invokeWithRuns([productionRun()]);

  assert.equal(result.status, "skipped-already-succeeded");
  assert.equal(calls.length, 1);
});

test("a failed production run is retried once within the same UTC hour", async () => {
  const { result, calls } = await invokeWithRuns([
    productionRun({ conclusion: "failure" })
  ]);

  assert.equal(result.status, "retry-dispatched");
  assert.equal(result.attempt, 2);
  assert.equal(result.maxAttempts, 3);
  assert.equal(calls.length, 2);
  assert.equal(calls[1].options.method, "POST");
});

test("the latest failed production run is retried even if an earlier run succeeded", async () => {
  const { result, calls } = await invokeWithRuns([
    productionRun({ run_number: 72, conclusion: "failure", created_at: "2026-12-11T09:12:00Z" }),
    productionRun({ run_number: 71, conclusion: "success", created_at: "2026-12-11T09:02:00Z" })
  ]);

  assert.equal(result.status, "retry-dispatched");
  assert.equal(result.attempt, 3);
  assert.equal(calls.length, 2);
});

test("the third production attempt is allowed after two failed runs", async () => {
  const { result, calls } = await invokeWithRuns([
    productionRun({ run_number: 72, conclusion: "failure", created_at: "2026-12-11T09:12:00Z" }),
    productionRun({ run_number: 71, conclusion: "timed_out", created_at: "2026-12-11T09:02:00Z" })
  ]);

  assert.equal(result.status, "retry-dispatched");
  assert.equal(result.attempt, 3);
  assert.equal(calls.length, 2);
});

test("no more than three production attempts are dispatched in one UTC hour", async () => {
  const { result, calls } = await invokeWithRuns([
    productionRun({ run_number: 73, conclusion: "failure", created_at: "2026-12-11T09:16:00Z" }),
    productionRun({ run_number: 72, conclusion: "cancelled", created_at: "2026-12-11T09:10:00Z" }),
    productionRun({ run_number: 71, conclusion: "failure", created_at: "2026-12-11T09:02:00Z" })
  ]);

  assert.equal(result.status, "skipped-retry-limit");
  assert.equal(result.attempts, 3);
  assert.equal(result.maxAttempts, 3);
  assert.equal(calls.length, 1);
});

test("a failed production run from the previous UTC hour does not consume this hour's retry budget", async () => {
  const { result, calls } = await invokeWithRuns([
    productionRun({ conclusion: "failure", created_at: "2026-12-11T08:58:00Z" })
  ]);

  assert.equal(result.status, "dispatched");
  assert.equal(result.attempt, 1);
  assert.equal(calls.length, 2);
});

test("legacy workflow-dispatch runs without a run-name marker fail closed as production", async () => {
  const { result, calls } = await invokeWithRuns([
    productionRun({ display_title: "Collect Proxies", status: "in_progress", conclusion: null })
  ]);

  assert.equal(result.status, "skipped-active");
  assert.equal(calls.length, 1);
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
  assert.equal(result.attempt, 1);
  assert.equal(calls.length, 2);

  const getHeaders = calls[0].options.headers;
  assert.equal(getHeaders.Authorization, "Bearer secret-value");
  assert.equal(getHeaders.Accept, "application/vnd.github+json");
  assert.equal(getHeaders["User-Agent"], "FastNodes-Collection-Scheduler/v1.1 (+https://github.com/rtwo2/FastNodes)");
  assert.equal(calls[0].options.method, undefined);

  const dispatch = calls[1];
  assert.match(dispatch.url, /actions\/workflows\/collect\.yml\/dispatches$/);
  assert.equal(dispatch.options.method, "POST");
  assert.equal(
    dispatch.options.headers["Content-Type"],
    "application/json"
  );
  assert.equal(dispatch.options.headers["User-Agent"], "FastNodes-Collection-Scheduler/v1.1 (+https://github.com/rtwo2/FastNodes)");
  assert.deepEqual(JSON.parse(dispatch.options.body), {
    ref: "main",
    inputs: { source_limit: "0" }
  });
});

test("an ambiguous dispatch response retains the lease cooldown", async () => {
  let postCount = 0;
  const scheduler = createScheduler(async (url, options = {}) => {
    if (options.method === "POST") {
      postCount++;
      throw new Error("connection reset after dispatch acceptance");
    }
    return jsonResponse({ workflow_runs: [] });
  });

  await assert.rejects(
    scheduler.scheduled(controller(), { GITHUB_TOKEN: "test-token" }),
    /connection reset after dispatch acceptance/
  );
  const next = await scheduler.scheduled(controller(), { GITHUB_TOKEN: "test-token" });
  assert.equal(next.status, "skipped-lease-busy");
  assert.equal(postCount, 1);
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
