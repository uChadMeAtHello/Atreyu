// =============================================================================
// ATREYU MANIFEST V3 SERVICE WORKER — CLIENT-SIDE HOST:PORT ROE GATE
// =============================================================================
// Security Invariants:
//   1. Disarmed (armed = false) by default on browser startup/install.
//   2. Unconditionally drops .mil, .gov, and .edu URLs inside the browser.
//   3. Requires exact host:port match against operator-configured allowlist
//      (normalizing localhost:3000 -> host.docker.internal:3000 when mapped)
//      BEFORE buffering or transmitting a single header to 127.0.0.1:8787.
// =============================================================================

const DEFAULT_STATE = {
  armed: false,
  apiBaseUrl: 'http://127.0.0.1:8787',
  extensionToken: '',
  allowedHostPorts: ['localhost:3000', '127.0.0.1:3000', 'host.docker.internal:3000'],
  mapLocalhostToDockerInternal: true,
  statsAccepted: 0,
  statsDropped: 0
};

let cfg = { ...DEFAULT_STATE };
const inFlight = new Map();
let pendingBatch = [];

chrome.storage.local.get(DEFAULT_STATE, (stored) => {
  cfg = { ...DEFAULT_STATE, ...stored };
});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return;
  for (const [k, v] of Object.entries(changes)) {
    cfg[k] = v.newValue;
  }
});

function extractHostPort(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const host = u.hostname.toLowerCase();
    // Never capture traffic destined for Atreyu's own Control Plane (:8787)
    if ((host === '127.0.0.1' || host === 'localhost') && u.port === '8787') {
      return null;
    }
    // Sovereign TLD hard block inside browser
    if (host.endsWith('.mil') || host.endsWith('.gov') || host.endsWith('.edu')) {
      return null;
    }
    const port = u.port || (u.protocol === 'https:' ? '443' : '80');
    return { urlObj: u, host, port, hostPort: `${host}:${port}` };
  } catch {
    return null;
  }
}

function isAllowedClientSide(parsed) {
  if (!cfg.armed || !cfg.extensionToken || !parsed) return false;
  const allowSet = new Set(
    (cfg.allowedHostPorts || []).map((s) => String(s).trim().toLowerCase()).filter(Boolean)
  );
  return allowSet.has(parsed.hostPort);
}

function rewriteForDockerScope(rawUrl, parsed) {
  if (
    cfg.mapLocalhostToDockerInternal &&
    (parsed.host === 'localhost' || parsed.host === '127.0.0.1')
  ) {
    const rewritten = new URL(rawUrl);
    rewritten.hostname = 'host.docker.internal';
    return rewritten.toString();
  }
  return rawUrl;
}

chrome.webRequest.onSendHeaders.addListener(
  (details) => {
    if (!cfg.armed) return;
    const parsed = extractHostPort(details.url);
    if (!parsed) return;

    if (!isAllowedClientSide(parsed)) {
      cfg.statsDropped = (cfg.statsDropped || 0) + 1;
      chrome.storage.local.set({ statsDropped: cfg.statsDropped });
      return;
    }

    const reqHeaders = {};
    for (const h of details.requestHeaders || []) {
      if (h.name && h.value !== undefined) {
        reqHeaders[h.name] = h.value;
      }
    }

    inFlight.set(details.requestId, {
      url: rewriteForDockerScope(details.url, parsed),
      method: details.method || 'GET',
      startTime: Date.now(),
      requestHeaders: reqHeaders
    });
  },
  { urls: ['http://*/*', 'https://*/*'] },
  ['requestHeaders']
);

chrome.webRequest.onCompleted.addListener(
  (details) => {
    const entry = inFlight.get(details.requestId);
    if (!entry) return;
    inFlight.delete(details.requestId);

    const respHeaders = {};
    for (const h of details.responseHeaders || []) {
      if (h.name && h.value !== undefined) {
        respHeaders[h.name] = h.value;
      }
    }

    pendingBatch.push({
      url: entry.url,
      method: entry.method,
      status_code: details.statusCode || 200,
      duration_ms: Math.max(1, Date.now() - entry.startTime),
      request_headers: entry.requestHeaders,
      request_body: '',
      response_headers: respHeaders,
      response_body: ''
    });

    if (pendingBatch.length >= 10) {
      flushBatch();
    }
  },
  { urls: ['http://*/*', 'https://*/*'] },
  ['responseHeaders']
);

chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    inFlight.delete(details.requestId);
  },
  { urls: ['http://*/*', 'https://*/*'] }
);

async function flushBatch() {
  if (pendingBatch.length === 0 || !cfg.extensionToken) return { flushed: 0 };
  const batch = pendingBatch.splice(0, 50);
  const endpoint = String(cfg.apiBaseUrl || 'http://127.0.0.1:8787').replace(/\/+$/, '') + '/api/v1/traffic/ingest';

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${cfg.extensionToken}`
      },
      body: JSON.stringify({ items: batch })
    });
    if (res.ok) {
      const data = await res.json();
      cfg.statsAccepted = (cfg.statsAccepted || 0) + (data.accepted || 0);
      chrome.storage.local.set({ statsAccepted: cfg.statsAccepted });
      return { flushed: data.accepted || 0 };
    }
    return { error: `HTTP ${res.status}` };
  } catch (err) {
    return { error: String(err) };
  }
}

setInterval(() => {
  if (cfg.armed && pendingBatch.length > 0) {
    flushBatch();
  }
}, 5000);

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === 'FLUSH_NOW') {
    flushBatch().then(sendResponse);
    return true;
  }
  return false;
});
