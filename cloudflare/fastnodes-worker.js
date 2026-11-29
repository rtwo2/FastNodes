// FastNodes second-vantage prober.
// v3.5.0 — testable core, explicit build label, bounded concurrency and SNI-aware TLS.
//
// Deploy with cloudflare/wrangler.toml and set the existing Worker name at deploy time.
// Auth: Cloudflare secret AUTH. Never put the token in source code.

import { connect as tcpConnect } from "cloudflare:sockets";
import { connect as tlsConnect } from "node:tls";
import { isIP } from "node:net";
import { createFastNodesWorker } from "./worker-core.mjs";

export default createFastNodesWorker({ tcpConnect, tlsConnect, isIP });
