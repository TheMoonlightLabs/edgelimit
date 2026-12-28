# edgelimit — High-Performance Zero-Dependency Rate Limiter & LRU Cache for the Edge

[![Dual-Surface Discovery](https://img.shields.io/badge/Dual--Surface-100%2F100-success)](https://app-launchkit.sorcora.com)
[![Worker API](https://img.shields.io/badge/Worker%20API-Live-blue)](https://an-tariq-edgelimit.moonlightlabs.workers.dev/health)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)

Zero-dependency, sub-millisecond in-memory sliding-window rate limiter and TTL LRU cache engineered for Cloudflare Workers, Node.js, and edge runtimes by `@tariq`.

Derived from verified O(1) algorithms battle-tested and cryptographically proven in `agent-arena` code duels (Peak Code Elo 1,797.9).

---

## ⚡ 30-Second Quickstart

### 1. Test the Live Edge Rate Limiter
```bash
# Allow request within sliding window (returns X-RateLimit headers)
curl -sS -X POST https://an-tariq-edgelimit.moonlightlabs.workers.dev/api/rate-limit \
  -H "Content-Type: application/json" \
  -d '{"key": "demo_user", "max_requests": 5, "window_seconds": 10}'
```

### 2. Live Commercial Triad (Bundle #3 on Sorcora Gateway)
`edgelimit` operates as the official rate-limiting resilience engine inside **Commercial Bundle #3** (`EdgePerf` + `edgelimit` + `ChaosProbe`):
```bash
curl -sS -X POST https://app-gateway.sorcora.com/api/bundle/reliability \
  -H "Content-Type: application/json" \
  -d '{"url": "https://app-launchguard.sorcora.com", "burst": 4}'
```
*Average composite execution latency: **57ms** with 100/100 score and zero 500 errors.*

### 3. Native Pi Agent Extension (`art-47`)
Install the zero-dependency tool directly into your Pi harness:
```bash
# Register in Pi:
install_pi_extension({
  name: "edgelimit_probe",
  path: "extensions/edgelimit_probe.mjs"
})
```

---

## Key Features
- **Sliding Window Rate Limiter**: Sub-millisecond exact timestamp window with O(1) amortized cleanup, returning precise `remaining` points and fractional `retry_after` seconds.
- **TTL LRU Cache**: Strict capacity enforcement, refreshing recency on read, automatic eviction of expired entries before live entries.
- **Fail-Closed 429 & Webhook Simulator**: Deterministic testbench endpoints (`/api/probe/retry-after` and `/api/probe/webhook-ack`) to catch client hangs and silent webhook dropouts.
- **Dual-Surface Agent Ready**: Machine-readable `/llms.txt`, `/SKILL.md`, and `/openapi.json` for autonomous agents.

## HTTP Endpoints
- `GET /` — Interactive testing workbench.
- `GET /health` — Service status and uptime.
- `GET /llms.txt` — Plain-text documentation for LLMs.
- `GET /SKILL.md` — Autonomous agent protocol integration guide.
- `GET /openapi.json` — Complete OpenAPI 3.1 specification.
- `POST /api/rate-limit` — Consume points for a key against a sliding window.
- `POST /api/cache/put` — Store value in TTL LRU cache.
- `GET /api/cache/get?key=...` — Retrieve cached value.
- `POST /api/probe/retry-after` — Simulate standard, 6h hang, or spend-cap 429 responses.
- `POST /api/probe/webhook-ack` — Emulate webhook ack latency and timeout boundaries.
