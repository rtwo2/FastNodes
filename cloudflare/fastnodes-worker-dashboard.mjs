// FastNodes Cloudflare Dashboard Worker — generated from worker-core.mjs.
// Do not edit this generated file directly. Update the modular source and run:
//   python3 scripts/build_cloudflare_worker_dashboard.py
//
// Build: fastnodes-worker-v1.1
// Keep the existing Cloudflare Worker service name and AUTH secret when replacing it.

import { connect as tcpConnect } from "cloudflare:sockets";
import { connect as tlsConnect } from "node:tls";
import { isIP } from "node:net";

// Runtime-independent FastNodes Worker core.
// Inject the Cloudflare/Node connection primitives so the exact handler and probe
// logic can be exercised in Node.js CI without importing Cloudflare-only modules.

const WORKER_VERSION = "1.1";

const MAX_TARGETS = 25;
const MAX_CONCURRENT_PROBES = 4;
const TIMEOUT_MS = 4000;
const MAX_REASON_LENGTH = 250;
const MAX_REQUEST_BODY_BYTES = 64 * 1024;

function createFastNodesWorker({ tcpConnect, tlsConnect, isIP }) {
  if (typeof tcpConnect !== "function" ||
      typeof tlsConnect !== "function" ||
      typeof isIP !== "function") {
    throw new TypeError("FastNodes Worker requires tcpConnect, tlsConnect and isIP adapters.");
  }

  return {
    async fetch(request, env = {}) {
      const workerVersion =
        typeof env.WORKER_BUILD === "string" && env.WORKER_BUILD.trim()
          ? env.WORKER_BUILD.trim()
          : `fastnodes-worker-v${WORKER_VERSION}`;

      if (request.method !== "POST") {
        return json({ error: "POST only" }, 405, workerVersion);
      }

      // Fail closed if AUTH is missing or incorrect.
      if (
        typeof env.AUTH !== "string" ||
        env.AUTH.length === 0 ||
        request.headers.get("x-auth") !== env.AUTH
      ) {
        return json({ error: "auth" }, 401, workerVersion);
      }

      let bodyText;
      try {
        bodyText = await readRequestBodyLimited(request, MAX_REQUEST_BODY_BYTES);
      } catch (error) {
        if (error instanceof PayloadTooLargeError)
          return json({ error: "request body too large" }, 413, workerVersion);
        return json({ error: "bad json" }, 400, workerVersion);
      }

      let body;
      try {
        body = JSON.parse(bodyText);
      } catch {
        return json({ error: "bad json" }, 400, workerVersion);
      }

      if (!Array.isArray(body?.targets)) {
        return json({ error: "targets must be an array" }, 400, workerVersion);
      }

      // Reject rather than silently truncate. The collector already batches at 25,
      // and accepting a partial request could make omitted targets look untested.
      if (body.targets.length > MAX_TARGETS) {
        return json({ error: `maximum ${MAX_TARGETS} targets per request` }, 413, workerVersion);
      }

      const targets = body.targets;
      if (targets.length === 0) {
        return json({ results: [] }, 200, workerVersion);
      }

      const results = await mapWithConcurrency(
        targets,
        MAX_CONCURRENT_PROBES,
        async (target) => {
          try {
            return await probe(target, { tcpConnect, tlsConnect, isIP });
          } catch (error) {
            const message = String(error?.message ?? error);
            return {
              id: target?.id,
              tcp: classifyError(message),
              tls: target?.tls === true ? "failed" : null,
              reason: message.slice(0, MAX_REASON_LENGTH),
            };
          }
        }
      );

      return json({ results }, 200, workerVersion);
    },
  };
}

class PayloadTooLargeError extends Error {}

async function readRequestBodyLimited(request, maximumBytes) {
  const declaredLength = Number(request.headers.get("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > maximumBytes)
    throw new PayloadTooLargeError("request body too large");

  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maximumBytes) {
        await reader.cancel();
        throw new PayloadTooLargeError("request body too large");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

// Run a bounded number of probes while preserving request order in the response.
// A probe timeout starts only after a worker takes that target from the queue.
async function mapWithConcurrency(items, concurrency, mapper) {
  const results = new Array(items.length);
  let nextIndex = 0;
  const workerCount = Math.min(items.length, Math.max(1, concurrency));

  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const index = nextIndex++;
      if (index >= items.length) return;
      results[index] = await mapper(items[index], index);
    }
  });

  await Promise.all(workers);
  return results;
}

// Validate a DNS hostname without accepting URLs, paths, whitespace, or other
// unexpected input.
function isValidHostname(host) {
  if (
    typeof host !== "string" ||
    host.length === 0 ||
    host.length > 253 ||
    host !== host.trim()
  ) {
    return false;
  }

  const normalized = host.endsWith(".") ? host.slice(0, -1) : host;
  if (!normalized || normalized.length > 253) return false;

  return normalized.split(".").every((label) =>
    label.length >= 1 &&
    label.length <= 63 &&
    /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label)
  );
}

function isValidHost(host, isIP) {
  return (
    typeof host === "string" &&
    host.length > 0 &&
    host.length <= 253 &&
    host === host.trim() &&
    (isIP(host) !== 0 || isValidHostname(host))
  );
}

function isValidSni(sni, isIP) {
  if (sni === undefined || sni === null) return true;

  if (
    typeof sni !== "string" ||
    sni.length === 0 ||
    sni.length > 253 ||
    sni !== sni.trim()
  ) {
    return false;
  }

  // IP literals are valid input but are not sent as TLS SNI hostnames.
  return isIP(sni) !== 0 || isValidHostname(sni);
}

async function probe(target, adapters) {
  const { tcpConnect, tlsConnect, isIP } = adapters;
  const result = {
    id: target?.id,
    tcp: "error",
    tls: target?.tls === true ? "failed" : null,
    reason: null,
  };

  if (
    !target ||
    typeof target !== "object" ||
    Array.isArray(target) ||
    !Number.isInteger(target.id) ||
    !isValidHost(target.host, isIP) ||
    !Number.isInteger(target.port) ||
    target.port < 1 ||
    target.port > 65535 ||
    (target.tls !== undefined && typeof target.tls !== "boolean") ||
    !isValidSni(target.sni, isIP)
  ) {
    result.reason = "invalid target";
    return result;
  }

  const { host, port, tls } = target;

  try {
    if (tls === true) {
      await probeTls(host, port, target.sni, result, adapters);
    } else {
      await probeTcp(host, port, result, tcpConnect);
    }
  } catch (error) {
    const message = String(error?.message ?? error);
    result.reason = message.slice(0, MAX_REASON_LENGTH);

    if (result.tcp !== "ok") {
      result.tcp = classifyError(message);
    }

    if (tls === true && result.tls !== "ok") {
      result.tls = "failed";
    }
  }

  return result;
}

// Plain TCP probe.
async function probeTcp(host, port, result, tcpConnect) {
  let socket;

  try {
    socket = tcpConnect(
      { hostname: host, port },
      { secureTransport: "off" }
    );

    await withTimeout(socket.opened, TIMEOUT_MS);
    result.tcp = "ok";
  } finally {
    try {
      await socket?.close();
    } catch {
      // Ignore cleanup errors.
    }
  }
}

// TLS probe with endpoint host and SNI kept separate.
async function probeTls(host, port, requestedSni, result, adapters) {
  const { tlsConnect, isIP } = adapters;
  const effectiveSni =
    typeof requestedSni === "string" ? requestedSni : host;

  // SNI is a DNS hostname, not an IP literal.
  const sendSni = isIP(effectiveSni) === 0;

  await new Promise((resolve, reject) => {
    let socket;
    let timer;
    let settled = false;

    const finish = (error) => {
      if (settled) return;

      settled = true;
      clearTimeout(timer);

      if (socket) {
        socket.removeListener("connect", onTcpConnect);
        socket.removeListener("secureConnect", onSecureConnect);
        socket.removeListener("error", onError);
        socket.destroy();
      }

      if (error) reject(error);
      else resolve();
    };

    // TCP is established and TLS was configured with this SNI.
    // Report it even if the TLS handshake subsequently fails.
    const onTcpConnect = () => {
      result.tcp = "ok";
      if (sendSni) result.sni = effectiveSni;
    };

    // TLS handshake completed.
    const onSecureConnect = () => {
      result.tcp = "ok";

      // Explicitly require successful certificate authorization. This is stricter
      // than the collector's ordinary partial TLS probe, which only tests handshake
      // reachability and deliberately accepts self-signed certificates.
      if (socket.authorized !== true) {
        const authorizationError =
          socket.authorizationError || "certificate not authorized";

        result.tls = "failed";
        result.reason = String(authorizationError).slice(
          0,
          MAX_REASON_LENGTH
        );

        finish(new Error(result.reason));
        return;
      }

      result.tls = "ok";
      finish();
    };

    const onError = (error) => finish(error);

    timer = setTimeout(
      () => finish(new Error("timeout")),
      TIMEOUT_MS
    );

    try {
      const options = { host, port };

      // Apply requested SNI separately from endpoint hostname.
      if (sendSni) options.servername = effectiveSni;

      // Never disable certificate verification.
      socket = tlsConnect(options);

      socket.once("connect", onTcpConnect);
      socket.once("secureConnect", onSecureConnect);
      socket.once("error", onError);
    } catch (error) {
      finish(error);
    }
  });
}

// Promise timeout helper.
function withTimeout(promise, milliseconds) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error("timeout")),
      milliseconds
    );

    Promise.resolve(promise).then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        clearTimeout(timer);
        reject(error);
      }
    );
  });
}

// Normalize common network, policy, and TLS errors.
function classifyError(message) {
  return /proxy request failed.*cannot connect to the specified address|disallowed address/i.test(message)
    ? "blocked-address"
    : /refus/i.test(message)
      ? "refused"
      : /code 10[0-9]|cloudflare/i.test(message)
        ? "cf-blocked"
        : /tim(eout|ed ?out)/i.test(message)
          ? "timeout"
          : /dns|resolve|getaddrinfo|ENOTFOUND|EAI/i.test(message)
            ? "dns"
            : /tls|ssl|handshake|cert|authoriz/i.test(message)
              ? "tls-failed"
              : "error";
}

function json(value, status, workerVersion) {
  return new Response(JSON.stringify({ ...value, workerVersion }), {
    status,
    headers: {
      "content-type": "application/json",
    },
  });
}

export default createFastNodesWorker({ tcpConnect, tlsConnect, isIP });
