// FlowForge local mock sink.
//
// Simulates:
//   POST /slack/webhook          -> Slack incoming webhook (200)
//   POST /external/unstable      -> flaky third-party API (fault injectable)
//   POST /control/fault          -> configure fault injection
//   POST /control/reset          -> clear all faults + request log
//   GET  /control/requests       -> inspect what the engine actually sent
//   GET  /control/fault          -> current fault config
//   GET  /healthz                -> liveness
//
// Fault injection lets the LOCAL-04 test drive retry -> DLQ -> replay without
// touching any real network. All state is in-memory (resets on restart), which
// is exactly what you want for deterministic local runs.

const http = require("node:http");

const PORT = Number(process.env.PORT || 8090);
const MAX_LOG = 200;

/** @type {{mode: string, status: number, count: number, delayMs: number, remaining: number}} */
let fault = defaultFault();
let requests = [];

function defaultFault() {
  return { mode: "ok", status: 503, delayMs: 0, remaining: -1, count: 0 };
}

function logRequest(req, path, body, outcome) {
  requests.unshift({
    at: new Date().toISOString(),
    method: req.method,
    path,
    outcome,
    headers: pickHeaders(req.headers),
    body,
  });
  if (requests.length > MAX_LOG) requests.length = MAX_LOG;
}

function pickHeaders(h) {
  const keep = {};
  for (const k of Object.keys(h)) {
    // Never echo credentials back in the log view.
    if (/authorization|secret|token|api-key|cookie/i.test(k))
      keep[k] = "[REDACTED]";
    else keep[k] = h[k];
  }
  return keep;
}

function readBody(req, limit = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error("payload_too_large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function json(res, code, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(code, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(body),
  });
  res.end(body);
}

function shouldFail() {
  if (fault.mode === "ok") return false;
  if (fault.remaining === 0) return false; // budget exhausted -> auto-recover
  if (fault.remaining > 0) fault.remaining -= 1;
  return true;
}

async function handleUnstable(req, res, body) {
  fault.count += 1;
  const attemptNo = fault.count;

  if (fault.mode === "hang") {
    // Never respond: the engine should hit its per-node timeout.
    logRequest(req, "/external/unstable", body, "hang");
    return;
  }

  if (shouldFail()) {
    if (fault.delayMs > 0)
      await new Promise((r) => setTimeout(r, fault.delayMs));
    logRequest(req, "/external/unstable", body, `fail_${fault.status}`);
    return json(res, fault.status, {
      error: "injected_failure",
      mode: fault.mode,
      status: fault.status,
      attempt: attemptNo,
      remaining: fault.remaining,
    });
  }

  logRequest(req, "/external/unstable", body, "ok");
  return json(res, 200, {
    ok: true,
    attempt: attemptNo,
    recovered: fault.mode !== "ok",
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const path = url.pathname;

  try {
    if (req.method === "GET" && path === "/healthz") {
      return json(res, 200, { status: "ok", service: "mock-sink" });
    }

    if (req.method === "GET" && path === "/control/fault") {
      return json(res, 200, fault);
    }

    if (req.method === "GET" && path === "/control/requests") {
      return json(res, 200, { count: requests.length, requests });
    }

    if (req.method === "POST" && path === "/control/reset") {
      fault = defaultFault();
      requests = [];
      return json(res, 200, { reset: true });
    }

    if (req.method === "POST" && path === "/control/fault") {
      const raw = await readBody(req);
      const cfg = raw ? JSON.parse(raw) : {};
      const mode = String(cfg.mode || "ok");
      if (!["ok", "error", "hang"].includes(mode)) {
        return json(res, 400, { error: "mode must be one of ok|error|hang" });
      }
      fault = {
        mode,
        status: Number(cfg.status || 503),
        delayMs: Number(cfg.delayMs || 0),
        remaining: cfg.remaining === undefined ? -1 : Number(cfg.remaining),
        count: 0,
      };
      return json(res, 200, fault);
    }

    if (req.method !== "POST") {
      return json(res, 405, { error: "method_not_allowed" });
    }

    const body = await readBody(req);

    if (path === "/slack/webhook") {
      if (shouldFail()) {
        logRequest(req, path, body, `fail_${fault.status}`);
        return json(res, fault.status, {
          error: "injected_failure",
          mode: fault.mode,
        });
      }
      logRequest(req, path, body, "ok");
      // Slack returns plain text "ok" on success.
      res.writeHead(200, { "content-type": "text/plain" });
      return res.end("ok");
    }

    if (path === "/external/unstable") {
      return handleUnstable(req, res, body);
    }

    logRequest(req, path, body, "not_found");
    return json(res, 404, { error: "not_found", path });
  } catch (err) {
    return json(res, 400, {
      error: String(err && err.message ? err.message : err),
    });
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`[mock-sink] listening on :${PORT}`);
});
