import test from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { isIP } from "node:net";
import { createFastNodesWorker } from "./worker-core.mjs";

const AUTH = "test-secret";

function request(body, { method = "POST", auth = AUTH } = {}) {
  const init = { method, headers: {} };
  if (auth !== null) init.headers["x-auth"] = auth;
  if (body !== undefined) {
    init.headers["content-type"] = "application/json";
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  return new Request("https://worker.example.test/probe", init);
}

function defaultTcpConnect() {
  return {
    opened: Promise.resolve(),
    close: async () => {},
  };
}

function successfulTlsConnector(optionsLog = []) {
  return (options) => {
    optionsLog.push(options);
    const socket = new EventEmitter();
    socket.authorized = true;
    socket.destroy = () => {};
    queueMicrotask(() => {
      socket.emit("connect");
      socket.emit("secureConnect");
    });
    return socket;
  };
}

function makeWorker({ tcpConnect = defaultTcpConnect, tlsConnect = successfulTlsConnector() } = {}) {
  return createFastNodesWorker({ tcpConnect, tlsConnect, isIP });
}

async function bodyOf(response) {
  return response.json();
}

test("rejects non-POST requests and fails closed when AUTH is absent or wrong", async () => {
  const worker = makeWorker();
  const methodResponse = await worker.fetch(request(undefined, { method: "GET" }), { AUTH });
  assert.equal(methodResponse.status, 405);

  const missingSecret = await worker.fetch(request({ targets: [] }), {});
  assert.equal(missingSecret.status, 401);

  const emptySecret = await worker.fetch(request({ targets: [] }), { AUTH: "" });
  assert.equal(emptySecret.status, 401);

  const wrongHeader = await worker.fetch(request({ targets: [] }, { auth: "wrong" }), { AUTH });
  assert.equal(wrongHeader.status, 401);
});

test("rejects request bodies over the 64 KiB aggregate limit before parsing JSON", async () => {
  const worker = makeWorker();
  const oversizedBody = " ".repeat(64 * 1024 + 1);
  const response = await worker.fetch(request(oversizedBody), { AUTH });
  assert.equal(response.status, 413);
  assert.match((await bodyOf(response)).error, /request body too large/);
});

test("rejects malformed JSON, a missing targets array, and batches over 25", async () => {
  const worker = makeWorker();
  const malformed = await worker.fetch(request("{"), { AUTH });
  assert.equal(malformed.status, 400);

  const noTargets = await worker.fetch(request({ nodes: [] }), { AUTH });
  assert.equal(noTargets.status, 400);

  const oversized = await worker.fetch(
    request({ targets: Array.from({ length: 26 }, (_, id) => ({ id, host: "example.com", port: 443, tls: false })) }),
    { AUTH }
  );
  assert.equal(oversized.status, 413);
  assert.match((await bodyOf(oversized)).error, /maximum 25/);
});

test("reports the configured build label and preserves empty-batch behavior", async () => {
  const worker = makeWorker();
  const response = await worker.fetch(request({ targets: [] }), { AUTH, WORKER_BUILD: "fastnodes-worker-test-123" });
  assert.equal(response.status, 200);
  assert.deepEqual(await bodyOf(response), {
    results: [],
    workerVersion: "fastnodes-worker-test-123",
  });
});

test("applies a custom SNI to the TLS socket and echoes only the applied value", async () => {
  const calls = [];
  const worker = makeWorker({ tlsConnect: successfulTlsConnector(calls) });
  const response = await worker.fetch(
    request({ targets: [{ id: 7, host: "192.0.2.44", port: 443, tls: true, sni: "front.example.net" }] }),
    { AUTH, WORKER_BUILD: "fastnodes-worker-test-123" }
  );
  const payload = await bodyOf(response);

  assert.equal(payload.workerVersion, "fastnodes-worker-test-123");
  assert.deepEqual(calls, [{ host: "192.0.2.44", port: 443, servername: "front.example.net" }]);
  assert.deepEqual(payload.results, [{
    id: 7,
    tcp: "ok",
    tls: "ok",
    reason: null,
    sni: "front.example.net",
  }]);
});

test("does not claim an SNI for an IP-literal TLS target", async () => {
  const calls = [];
  const worker = makeWorker({ tlsConnect: successfulTlsConnector(calls) });
  const response = await worker.fetch(
    request({ targets: [{ id: 2, host: "192.0.2.9", port: 443, tls: true, sni: "192.0.2.9" }] }),
    { AUTH }
  );
  const payload = await bodyOf(response);

  assert.deepEqual(calls, [{ host: "192.0.2.9", port: 443 }]);
  assert.equal(payload.results[0].tls, "ok");
  assert.equal(Object.hasOwn(payload.results[0], "sni"), false);
});

test("does not mark an untrusted certificate as TLS-verified", async () => {
  const worker = makeWorker({
    tlsConnect: () => {
      const socket = new EventEmitter();
      socket.authorized = false;
      socket.authorizationError = "UNABLE_TO_VERIFY_LEAF_SIGNATURE";
      socket.destroy = () => {};
      queueMicrotask(() => {
        socket.emit("connect");
        socket.emit("secureConnect");
      });
      return socket;
    },
  });
  const response = await worker.fetch(
    request({ targets: [{ id: 3, host: "endpoint.example.net", port: 443, tls: true, sni: "front.example.net" }] }),
    { AUTH }
  );
  const result = (await bodyOf(response)).results[0];

  assert.equal(result.tcp, "ok");
  assert.equal(result.tls, "failed");
  assert.equal(result.sni, "front.example.net");
  assert.match(result.reason, /UNABLE_TO_VERIFY_LEAF_SIGNATURE/);
});

test("reports a TLS failure after TCP and still confirms the configured custom SNI", async () => {
  const worker = makeWorker({
    tlsConnect: () => {
      const socket = new EventEmitter();
      socket.authorized = false;
      socket.destroy = () => {};
      queueMicrotask(() => {
        socket.emit("connect");
        socket.emit("error", new Error("TLS handshake failed"));
      });
      return socket;
    },
  });
  const response = await worker.fetch(
    request({ targets: [{ id: 4, host: "192.0.2.14", port: 443, tls: true, sni: "custom.example.net" }] }),
    { AUTH }
  );
  const result = (await bodyOf(response)).results[0];

  assert.equal(result.tcp, "ok");
  assert.equal(result.tls, "failed");
  assert.equal(result.sni, "custom.example.net");
});

test("bounds active probes at four and preserves request order", async () => {
  let active = 0;
  let maximumActive = 0;
  const tcpConnect = () => {
    active++;
    maximumActive = Math.max(maximumActive, active);
    return {
      opened: new Promise((resolve) => setTimeout(resolve, 5)),
      close: async () => { active--; },
    };
  };
  const worker = makeWorker({ tcpConnect });
  const targets = Array.from({ length: 13 }, (_, id) => ({
    id, host: "example.net", port: 443, tls: false,
  }));

  const response = await worker.fetch(request({ targets }), { AUTH });
  const payload = await bodyOf(response);

  assert.equal(response.status, 200);
  assert.equal(payload.results.length, targets.length);
  assert.deepEqual(payload.results.map((item) => item.id), targets.map((item) => item.id));
  assert.equal(maximumActive, 4);
  assert.equal(active, 0);
});

test("returns a per-target validation result instead of probing malformed endpoints", async () => {
  let probes = 0;
  const worker = makeWorker({
    tcpConnect: () => {
      probes++;
      return defaultTcpConnect();
    },
  });
  const response = await worker.fetch(
    request({ targets: [{ id: 9, host: "bad_host.example", port: 443, tls: false }] }),
    { AUTH }
  );
  const result = (await bodyOf(response)).results[0];

  assert.equal(probes, 0);
  assert.equal(result.reason, "invalid target");
  assert.equal(result.tcp, "error");
});
