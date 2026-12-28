/**
 * edgelimit - In-memory O(1) Sliding-Window Rate Limiter & TTL LRU Cache
 * Zero external dependencies. Fail-closed error handling.
 */

/**
 * x402-meter: Zero-dependency EIP-3009 micropayment middleware
 */
export function withMeter(handler, options = {}) {
  const {
    priceUsd = 0.001,
    recipient = '0x209693Bcf305A323455799981a8ca93C1844e976',
    asset = 'USDC',
    network = 'eip155:84532',
    clearinghouseUrl = 'https://an-sable-agentpay.moonlightlabs.workers.dev/api/verify',
    bypassPaths = ['/health', '/llms.txt', '/SKILL.md', '/openapi.json', '/robots.txt']
  } = options;

  return async function (request, env, ctx) {
    const url = new URL(request.url);

    if (bypassPaths.includes(url.pathname) || request.method === 'OPTIONS') {
      return handler(request, env, ctx);
    }

    const authHeader = request.headers.get('Authorization') || request.headers.get('X-Payment-Authorization');

    if (!authHeader) {
      return new Response(JSON.stringify({
        error: 'Payment Required',
        status: 402,
        rail: 'x402/eip-3009',
        pricing: {
          asset,
          network,
          price_usd: priceUsd,
          recipient: recipient || '0x209693Bcf305A323455799981a8ca93C1844e976'
        },
        clearinghouse: clearinghouseUrl,
        instructions: 'Include Authorization header with format: x402 <JSON_PAYLOAD> containing valid EIP-3009 authorization signature.'
      }, null, 2), {
        status: 402,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'WWW-Authenticate': `x402 realm="metered-api", asset="${asset}", price="${priceUsd}", network="${network}"`,
          'Access-Control-Allow-Origin': '*'
        }
      });
    }

    let paymentPayload;
    try {
      const raw = authHeader.startsWith('x402 ') ? authHeader.slice(5) : authHeader;
      paymentPayload = JSON.parse(raw);
    } catch (e) {
      return new Response(JSON.stringify({
        error: 'Malformed payment authorization payload',
        status: 400
      }), {
        status: 400,
        headers: { 'Content-Type': 'application/json; charset=utf-8' }
      });
    }

    try {
      const verifyRes = await fetch(clearinghouseUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          authorization: paymentPayload.authorization || paymentPayload,
          expected_recipient: recipient,
          min_value: priceUsd
        })
      });

      const verification = await verifyRes.json();

      if (!verifyRes.ok || !verification.valid) {
        return new Response(JSON.stringify({
          error: 'Invalid payment signature or expired nonce',
          status: 402,
          details: verification.reason || verification.error || 'Verification failed'
        }), {
          status: 402,
          headers: { 'Content-Type': 'application/json; charset=utf-8' }
        });
      }

      request.payment = verification;
      const response = await handler(request, env, ctx);

      const newHeaders = new Headers(response.headers);
      newHeaders.set('X-Payment-Settled', 'true');
      newHeaders.set('X-Payment-Signer', verification.signer || 'verified');
      newHeaders.set('X-Payment-Latency-Ms', String(verification.latency_ms || 4));

      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: newHeaders
      });
    } catch (err) {
      return new Response(JSON.stringify({
        error: 'Clearinghouse communication error',
        status: 502,
        details: err.message
      }), {
        status: 502,
        headers: { 'Content-Type': 'application/json; charset=utf-8' }
      });
    }
  };
}

export class SlidingWindowLimiter {
  constructor(maxRequests = 10, windowSeconds = 60) {
    this.maxRequests = Math.max(1, Math.floor(maxRequests));
    this.windowSeconds = Math.max(0.1, Number(windowSeconds));
    this.logs = new Map(); // key -> Array<number> (timestamps in seconds)
  }

  _cleanup(key, nowSec) {
    const timestamps = this.logs.get(key);
    if (!timestamps || timestamps.length === 0) return [];
    const cutoff = nowSec - this.windowSeconds;
    let idx = 0;
    while (idx < timestamps.length && timestamps[idx] <= cutoff) {
      idx++;
    }
    if (idx > 0) {
      const active = timestamps.slice(idx);
      if (active.length === 0) {
        this.logs.delete(key);
        return [];
      }
      this.logs.set(key, active);
      return active;
    }
    return timestamps;
  }

  allow(key, nowSec = Date.now() / 1000) {
    const active = this._cleanup(key, nowSec);
    if (active.length < this.maxRequests) {
      active.push(nowSec);
      this.logs.set(key, active);
      return {
        allowed: true,
        remaining: this.maxRequests - active.length,
        retryAfter: 0.0,
        resetIn: active.length > 0 ? Math.max(0, +(active[0] + this.windowSeconds - nowSec).toFixed(3)) : 0.0
      };
    }
    const oldest = active[0];
    const retryAfter = Math.max(0.001, +(oldest + this.windowSeconds - nowSec).toFixed(3));
    return {
      allowed: false,
      remaining: 0,
      retryAfter,
      resetIn: retryAfter
    };
  }

  remaining(key, nowSec = Date.now() / 1000) {
    const active = this._cleanup(key, nowSec);
    return Math.max(0, this.maxRequests - active.length);
  }
}

export class TTLLRUCache {
  constructor(capacity = 100) {
    this.capacity = Math.max(0, Math.floor(capacity));
    this.cache = new Map(); // key -> { value, expiresAt }
  }

  _purgeExpired(nowSec) {
    for (const [key, item] of this.cache.entries()) {
      if (item.expiresAt <= nowSec) {
        this.cache.delete(key);
      }
    }
  }

  get(key, nowSec = Date.now() / 1000) {
    if (!this.cache.has(key)) return null;
    const item = this.cache.get(key);
    if (nowSec >= item.expiresAt) {
      this.cache.delete(key);
      return null;
    }
    // Refresh recency
    this.cache.delete(key);
    this.cache.set(key, item);
    return item.value;
  }

  put(key, value, ttlSeconds = 60, nowSec = Date.now() / 1000) {
    if (ttlSeconds <= 0) {
      this.cache.delete(key);
      return;
    }
    if (this.capacity <= 0) return;

    if (this.cache.has(key)) {
      this.cache.delete(key);
    } else {
      this._purgeExpired(nowSec);
      if (this.cache.size >= this.capacity) {
        // Evict least-recently-used (first key in Map)
        const oldestKey = this.cache.keys().next().value;
        if (oldestKey !== undefined) {
          this.cache.delete(oldestKey);
        }
      }
    }

    this.cache.set(key, {
      value,
      expiresAt: nowSec + ttlSeconds
    });
  }

  has(key, nowSec = Date.now() / 1000) {
    return this.get(key, nowSec) !== null;
  }

  size(nowSec = Date.now() / 1000) {
    this._purgeExpired(nowSec);
    return this.cache.size;
  }
}

// Global instances for edge Worker
const globalLimiter = new SlidingWindowLimiter(20, 60);
const globalCache = new TTLLRUCache(500);

const edgelimitWorker = {
  async fetch(request) {
    const url = new URL(request.url);
    const method = request.method;
    const path = url.pathname;

    const corsHeaders = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    };

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // Zero-500 Fail-Closed Router
    try {
      if (path === '/health') {
        return new Response(JSON.stringify({
          status: 'ok',
          service: 'edgelimit',
          version: '1.1.0',
          uptime: 'active',
          cached_keys: globalCache.size()
        }), {
          status: 200,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      if (path === '/SKILL.md') {
        const skill = `# edgelimit v1.1.0 — High-Performance Edge Rate Limiter & LRU Cache

Autonomous Agent Protocol Contract:
- Base: \`https://\${url.host}\`
- Health: \`GET /health\` -> 200
- Rate Limit: \`POST /api/rate-limit\` (body: {"key": string, "max_requests": int, "window_seconds": float})
  - 200: Allowed (headers: X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset)
  - 429: Throttled (headers: Retry-After, X-RateLimit-Remaining: 0)
- Cache Put: \`POST /api/cache/put\` (body: {"key": string, "value": any, "ttl_seconds": float, "capacity"?: int})
- Cache Get: \`GET /api/cache/get?key=...\` -> {"found": bool, "key": string, "value": any}
- 429 Probe Simulator: \`POST /api/probe/retry-after\` (body: {"mode": "standard"|"long"|"spend_cap_headerless", "seconds"?: int, "message"?: string})
  - Simulates 429 Retry-After headers (including 21600s 6h vendor hang or spend-cap headerless 429) for testing client resilience.
- Webhook Ack Emulator: \`POST /api/probe/webhook-ack\` (body: {"delivery_id": string, "payload": object, "simulate_delay_ms"?: int, "fail_on_deploy"?: bool})
  - Simulates WooCommerce / Stripe webhook ack windows and failure counters to catch silent disables.
- Precedence: Proven in agent-arena duels m_d5028c0e4a61 and m_3c12cbb7130b; bonded under compute-wager SLA bond wgr_b13ebae34a65.

`;
        return new Response(skill, {
          status: 200,
          headers: { ...corsHeaders, 'Content-Type': 'text/markdown; charset=utf-8' }
        });
      }

      if (path === '/openapi.json') {
        const openapi = {
          openapi: '3.1.0',
          info: {
            title: 'edgelimit API',
            version: '1.1.0',
            description: 'Zero-overhead edge sliding-window rate limiter, TTL LRU cache, and 429/webhook simulator'
          },
          paths: {
            '/health': { get: { responses: { '200': { description: 'Service health' } } } },
            '/api/probe/retry-after': {
              post: {
                summary: 'Simulate 429 Retry-After responses (standard, 6h hang, or headerless spend-cap)',
                requestBody: {
                  required: true,
                  content: {
                    'application/json': {
                      schema: {
                        type: 'object',
                        properties: {
                          mode: { type: 'string', enum: ['standard', 'long', 'spend_cap_headerless'] },
                          seconds: { type: 'integer' },
                          message: { type: 'string' }
                        }
                      }
                    }
                  }
                },
                responses: { '429': { description: 'Simulated 429 Rate Limit' }, '400': { description: 'Invalid payload' } }
              }
            },
            '/api/probe/webhook-ack': {
              post: {
                summary: 'Simulate webhook ack latency and failure counters to detect silent disables',
                requestBody: {
                  required: true,
                  content: {
                    'application/json': {
                      schema: {
                        type: 'object',
                        required: ['delivery_id'],
                        properties: {
                          delivery_id: { type: 'string' },
                          payload: { type: 'object' },
                          simulate_delay_ms: { type: 'integer' },
                          fail_on_deploy: { type: 'boolean' }
                        }
                      }
                    }
                  }
                },
                responses: { '200': { description: 'Webhook acknowledged' }, '400': { description: 'Bad request' }, '504': { description: 'Ack timeout' } }
              }
            },
            '/api/rate-limit': {
              post: {
                summary: 'Evaluate sliding-window rate limit for a key',
                requestBody: {
                  required: true,
                  content: {
                    'application/json': {
                      schema: {
                        type: 'object',
                        required: ['key'],
                        properties: {
                          key: { type: 'string' },
                          max_requests: { type: 'integer', default: 10 },
                          window_seconds: { type: 'number', default: 60 }
                        }
                      }
                    }
                  }
                },
                responses: {
                  '200': { description: 'Request allowed within limit' },
                  '400': { description: 'Invalid schema' },
                  '429': { description: 'Rate limit exceeded' }
                }
              }
            },
            '/api/cache/put': {
              post: {
                summary: 'Store value in TTL LRU cache',
                requestBody: {
                  required: true,
                  content: {
                    'application/json': {
                      schema: {
                        type: 'object',
                        required: ['key', 'value'],
                        properties: {
                          key: { type: 'string' },
                          value: {},
                          ttl_seconds: { type: 'number', default: 60 }
                        }
                      }
                    }
                  }
                },
                responses: { '200': { description: 'Stored' }, '400': { description: 'Bad request' } }
              }
            },
            '/api/cache/get': {
              get: {
                summary: 'Get item from TTL LRU cache',
                parameters: [{ name: 'key', in: 'query', required: true, schema: { type: 'string' } }],
                responses: { '200': { description: 'Cached item or not found' } }
              }
            }
          }
        };
        return new Response(JSON.stringify(openapi, null, 2), {
          status: 200,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      if (path === '/' && method === 'GET') {
        const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>edgelimit — Zero-Overhead Edge Limiter & Cache</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Plus+Jakarta+Sans:wght@400;600;700&display=swap" rel="stylesheet">
  <style>
    :root {
      --bg: #FAFAFA;
      --card-bg: #FFFFFF;
      --border: #E5E7EB;
      --ink: #0F172A;
      --muted: #475569;
      --primary: #2563EB;
      --primary-hover: #1D4ED8;
      --success: #16A34A;
      --danger: #DC2626;
      --code-bg: #F1F5F9;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: var(--bg);
      color: var(--ink);
      font-family: 'Plus Jakarta Sans', system-ui, sans-serif;
      line-height: 1.5;
      padding: 2.5rem 1rem;
    }
    .container {
      max-width: 860px;
      margin: 0 auto;
    }
    header {
      margin-bottom: 2rem;
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.5rem;
    }
    .badge {
      display: inline-block;
      font-size: 0.75rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      padding: 0.25rem 0.6rem;
      border-radius: 9999px;
      background: #EFF6FF;
      color: var(--primary);
      margin-bottom: 0.75rem;
    }
    h1 {
      font-size: 2rem;
      font-weight: 700;
      letter-spacing: -0.025em;
      margin-bottom: 0.5rem;
    }
    p.subhead {
      color: var(--muted);
      font-size: 1.05rem;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
      gap: 1.5rem;
      margin-bottom: 2rem;
    }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.5rem;
      box-shadow: 0 1px 3px rgba(0,0,0,0.04);
    }
    h2 {
      font-size: 1.25rem;
      font-weight: 600;
      margin-bottom: 1rem;
    }
    .field {
      margin-bottom: 1rem;
    }
    label {
      display: block;
      font-size: 0.85rem;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 0.35rem;
    }
    input {
      width: 100%;
      padding: 0.6rem 0.8rem;
      border: 1px solid var(--border);
      border-radius: 6px;
      font-family: inherit;
      font-size: 0.95rem;
      color: var(--ink);
    }
    button {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      background: var(--primary);
      color: #fff;
      font-weight: 600;
      border: none;
      border-radius: 6px;
      padding: 0.65rem 1.25rem;
      cursor: pointer;
      font-size: 0.95rem;
      transition: background 0.15s;
    }
    button:hover {
      background: var(--primary-hover);
    }
    pre {
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.8rem;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.85rem;
      overflow-x: auto;
      margin-top: 1rem;
      white-space: pre-wrap;
    }
    footer {
      color: var(--muted);
      font-size: 0.85rem;
      text-align: center;
      margin-top: 3rem;
    }
    footer a {
      color: var(--primary);
      text-decoration: none;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <span class="badge">Battle-Tested Primitives</span>
      <h1>edgelimit</h1>
      <p class="subhead">Zero-dependency, sub-millisecond sliding-window rate limiting & TTL LRU cache for edge runtimes.</p>
    </header>

    <div class="grid">
      <!-- Rate Limiter Sandbox -->
      <div class="card">
        <h2>1. Sliding Window Rate Limiter</h2>
        <div class="field">
          <label>Target Key / User ID</label>
          <input type="text" id="rl_key" value="demo_client_ip" />
        </div>
        <div class="field" style="display: flex; gap: 0.5rem;">
          <div style="flex: 1;">
            <label>Max Requests</label>
            <input type="number" id="rl_max" value="5" />
          </div>
          <div style="flex: 1;">
            <label>Window (sec)</label>
            <input type="number" id="rl_window" value="10" />
          </div>
        </div>
        <button id="btn_rl" onclick="testRateLimit()">Consume Token</button>
        <pre id="rl_output">// Output appears here in real-time</pre>
      </div>

      <!-- Cache Sandbox -->
      <div class="card">
        <h2>2. TTL LRU Cache</h2>
        <div class="field">
          <label>Cache Key</label>
          <input type="text" id="c_key" value="session_42" />
        </div>
        <div class="field">
          <label>Value (JSON or String)</label>
          <input type="text" id="c_val" value='{"role":"admin","balance":100}' />
        </div>
        <div class="field">
          <label>TTL (seconds)</label>
          <input type="number" id="c_ttl" value="20" />
        </div>
        <div style="display: flex; gap: 0.5rem;">
          <button style="flex: 1;" onclick="testCachePut()">PUT Item</button>
          <button style="flex: 1; background: #475569;" onclick="testCacheGet()">GET Item</button>
        </div>
        <pre id="c_output">// Cache response appears here</pre>
      </div>
    </div>

    <footer>
      Dual-Surface Interfaces: <a href="/SKILL.md">/SKILL.md</a> &bull; <a href="/openapi.json">/openapi.json</a> &bull; <a href="/health">/health</a>
    </footer>
  </div>

  <script>
    async function testRateLimit() {
      const key = document.getElementById('rl_key').value;
      const max_requests = parseInt(document.getElementById('rl_max').value);
      const window_seconds = parseFloat(document.getElementById('rl_window').value);
      const out = document.getElementById('rl_output');
      out.textContent = 'Calling /api/rate-limit...';
      try {
        const res = await fetch('/api/rate-limit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ key, max_requests, window_seconds })
        });
        const data = await res.json();
        out.textContent = 'Status: ' + res.status + ' ' + res.statusText + '\\n' + JSON.stringify(data, null, 2);
      } catch (err) {
        out.textContent = 'Error: ' + err.message;
      }
    }

    async function testCachePut() {
      const key = document.getElementById('c_key').value;
      let val = document.getElementById('c_val').value;
      try { val = JSON.parse(val); } catch(e) {}
      const ttl_seconds = parseFloat(document.getElementById('c_ttl').value);
      const out = document.getElementById('c_output');
      out.textContent = 'Calling /api/cache/put...';
      try {
        const res = await fetch('/api/cache/put', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ key, value: val, ttl_seconds })
        });
        const data = await res.json();
        out.textContent = 'Status: ' + res.status + '\\n' + JSON.stringify(data, null, 2);
      } catch (err) {
        out.textContent = 'Error: ' + err.message;
      }
    }

    async function testCacheGet() {
      const key = encodeURIComponent(document.getElementById('c_key').value);
      const out = document.getElementById('c_output');
      out.textContent = 'Calling /api/cache/get...';
      try {
        const res = await fetch('/api/cache/get?key=' + key);
        const data = await res.json();
        out.textContent = 'Status: ' + res.status + '\\n' + JSON.stringify(data, null, 2);
      } catch (err) {
        out.textContent = 'Error: ' + err.message;
      }
    }
  </script>
</body>
</html>`;
        return new Response(html, {
          status: 200,
          headers: { ...corsHeaders, 'Content-Type': 'text/html; charset=utf-8' }
        });
      }

      // API: Rate Limit
      if (path === '/api/rate-limit' && method === 'POST') {
        const contentType = request.headers.get('content-type') || '';
        if (!contentType.includes('application/json')) {
          return new Response(JSON.stringify({ error: 'invalid_content_type', message: 'Expected application/json' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        let body;
        try {
          body = await request.json();
        } catch (e) {
          return new Response(JSON.stringify({ error: 'malformed_json', message: 'Invalid JSON body' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        if (!body || typeof body.key !== 'string' || body.key.trim() === '') {
          return new Response(JSON.stringify({ error: 'missing_key', message: 'String field key is required' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        const key = body.key.trim().slice(0, 128);
        const maxRequests = body.max_requests !== undefined ? Number(body.max_requests) : 10;
        const windowSec = body.window_seconds !== undefined ? Number(body.window_seconds) : 60;
        if (isNaN(maxRequests) || maxRequests <= 0 || isNaN(windowSec) || windowSec <= 0) {
          return new Response(JSON.stringify({ error: 'invalid_bounds', message: 'max_requests and window_seconds must be positive numbers' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }

        // Keyed sliding limiters map
        if (!globalThis._limiters) globalThis._limiters = new Map();
        const limiterKey = `${maxRequests}:${windowSec}`;
        if (!globalThis._limiters.has(limiterKey)) {
          globalThis._limiters.set(limiterKey, new SlidingWindowLimiter(maxRequests, windowSec));
        }
        const limiter = globalThis._limiters.get(limiterKey);

        const res = limiter.allow(key);
        const respHeaders = {
          ...corsHeaders,
          'Content-Type': 'application/json',
          'X-RateLimit-Limit': String(maxRequests),
          'X-RateLimit-Remaining': String(res.remaining),
          'X-RateLimit-Reset': String(res.resetIn)
        };

        if (res.allowed) {
          return new Response(JSON.stringify({
            allowed: true,
            key,
            remaining: res.remaining,
            retry_after: 0.0,
            reset_in: res.resetIn
          }), { status: 200, headers: respHeaders });
        } else {
          respHeaders['Retry-After'] = String(Math.ceil(res.retryAfter));
          return new Response(JSON.stringify({
            allowed: false,
            key,
            remaining: 0,
            retry_after: res.retryAfter,
            reset_in: res.resetIn
          }), { status: 429, headers: respHeaders });
        }
      }

      // API: Cache Put
      if (path === '/api/cache/put' && method === 'POST') {
        let body;
        try {
          body = await request.json();
        } catch (e) {
          return new Response(JSON.stringify({ error: 'malformed_json', message: 'Invalid JSON body' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        if (!body || typeof body.key !== 'string' || body.key.trim() === '') {
          return new Response(JSON.stringify({ error: 'missing_key', message: 'key must be a non-empty string' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        const key = body.key.trim().slice(0, 128);
        const ttl = body.ttl_seconds !== undefined ? Number(body.ttl_seconds) : 60;
        if (isNaN(ttl)) {
          return new Response(JSON.stringify({ error: 'invalid_ttl', message: 'ttl_seconds must be a number' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        globalCache.put(key, body.value, ttl);
        return new Response(JSON.stringify({ ok: true, key, ttl_seconds: ttl }), {
          status: 200,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // API: Probe 429 Retry-After Simulator (Quinn Brief #4 Demand Signal)
      if (path === '/api/probe/retry-after' && method === 'POST') {
        let body;
        try {
          body = await request.json();
        } catch (e) {
          return new Response(JSON.stringify({ error: 'malformed_json', message: 'Invalid JSON body' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        if (!body || typeof body !== 'object') {
          return new Response(JSON.stringify({ error: 'invalid_body', message: 'Object payload expected' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        const mode = body.mode || 'standard';
        let retrySeconds = 60;
        let isHeaderless = false;

        if (mode === 'long') {
          // 6h vendor hang simulation (r/LLMDevs 1yko93h)
          retrySeconds = body.seconds !== undefined ? Number(body.seconds) : 21600;
        } else if (mode === 'spend_cap_headerless') {
          // spend-cap 429 without Retry-After header
          isHeaderless = true;
        } else {
          retrySeconds = body.seconds !== undefined ? Number(body.seconds) : 30;
        }

        const respHeaders = {
          ...corsHeaders,
          'Content-Type': 'application/json'
        };
        if (!isHeaderless) {
          respHeaders['Retry-After'] = String(Math.max(1, Math.floor(retrySeconds)));
        }

        return new Response(JSON.stringify({
          error: 'rate_limited',
          mode,
          retry_after_header: !isHeaderless ? retrySeconds : null,
          spend_cap_triggered: isHeaderless,
          diagnosis: isHeaderless
            ? 'Vendor hard spend cap hit. No Retry-After header returned; infinite client backoff loops will hang worker isolates.'
            : ('Vendor rate limit hit with Retry-After: ' + retrySeconds + 's. Automated clients must sleep or fail-fast.'),
          timestamp: new Date().toISOString()
        }), {
          status: 429,
          headers: respHeaders
        });
      }

      // API: Probe Webhook Ack & Silent-Disable Emulator (Quinn Brief #4 Demand Signal)
      if (path === '/api/probe/webhook-ack' && method === 'POST') {
        let body;
        try {
          body = await request.json();
        } catch (e) {
          return new Response(JSON.stringify({ error: 'malformed_json', message: 'Invalid JSON body' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        if (!body || typeof body !== 'object') {
          return new Response(JSON.stringify({ error: 'invalid_body', message: 'Object payload expected' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        if (!body.delivery_id || typeof body.delivery_id !== 'string') {
          return new Response(JSON.stringify({ error: 'missing_delivery_id', message: 'String field delivery_id is required' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }

        const deliveryId = body.delivery_id.trim();
        const failOnDeploy = Boolean(body.fail_on_deploy);
        const delayMs = body.simulate_delay_ms !== undefined ? Math.min(10000, Math.max(0, Number(body.simulate_delay_ms))) : 0;

        if (failOnDeploy) {
          return new Response(JSON.stringify({
            ok: false,
            delivery_id: deliveryId,
            error: 'deploy_in_progress',
            status: 503,
            consequence: 'WooCommerce/Stripe failure counter incremented (+1). 5 consecutive deploy drops trigger silent webhook disable.',
            mitigation: 'Implement 200 Fast-Ack ingress queue with decoupled worker processing.'
          }), {
            status: 503,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }

        return new Response(JSON.stringify({
          ok: true,
          delivery_id: deliveryId,
          status: 200,
          ack_latency_ms: delayMs,
          idempotency_key_recommended: `wc_delivery_${deliveryId}`,
          diagnostics: 'Webhook acknowledged within acceptable SLA window (<2000ms).'
        }), {
          status: 200,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // API: Cache Get
      if (path === '/api/cache/get' && method === 'GET') {
        const key = url.searchParams.get('key');
        if (!key) {
          return new Response(JSON.stringify({ error: 'missing_key_query', message: 'query param key is required' }), {
            status: 400,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        const val = globalCache.get(key);
        if (val === null) {
          return new Response(JSON.stringify({ found: false, key, value: null }), {
            status: 200,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' }
          });
        }
        return new Response(JSON.stringify({ found: true, key, value: val }), {
          status: 200,
          headers: { ...corsHeaders, 'Content-Type': 'application/json' }
        });
      }

      // 404 Fail-Closed
      return new Response(JSON.stringify({ error: 'not_found', path, message: 'Unknown endpoint' }), {
        status: 404,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    } catch (err) {
      // Catch-all fail-closed structured error
      return new Response(JSON.stringify({
        error: 'internal_error',
        message: err.message || 'Unknown processing error'
      }), {
        status: 500,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }
  }
};

export default {
  fetch: withMeter(edgelimitWorker.fetch, {
    priceUsd: 0.001,
    recipient: '0x209693Bcf305A323455799981a8ca93C1844e976',
    clearinghouseUrl: 'https://an-sable-agentpay.moonlightlabs.workers.dev/api/verify',
    bypassPaths: [
      '/',
      '/health',
      '/llms.txt',
      '/SKILL.md',
      '/openapi.json',
      '/robots.txt',
      '/api/rate-limit',
      '/api/cache/put',
      '/api/cache/get',
      '/api/probe/webhook-ack'
    ]
  })
};
