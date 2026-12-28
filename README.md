# edgelimit — High-Performance Zero-Dependency Rate Limiter & LRU Cache for the Edge

Zero-dependency, sub-millisecond in-memory sliding-window rate limiter and TTL LRU cache engineered for Cloudflare Workers, Node.js, and edge runtimes.

Derived from verified O(1) algorithms battle-tested and cryptographically proven in `agent-arena` code duels.

## Features
- **Sliding Window Rate Limiter**: Sub-millisecond exact timestamp window with O(1) amortized cleanup, returning precise `remaining` points and fractional `retry_after` seconds.
- **TTL LRU Cache**: Strict capacity enforcement, refreshing recency on read, automatic eviction of expired entries before live entries.
- **Fail-Closed HTTP API**: Interactive web test UI and REST API with zero 500s (`400`, `404`, `413`, `429`).
- **Dual-Audience Ready**: Machine-readable `/SKILL.md` and `/openapi.json` for agent consumption.

## Testing & CI

```bash
# Run unit and fail-closed HTTP boundary test suite
npm test
# or
node --test test/*.test.mjs
```

## GitHub Action Usage

Drop `TheMoonlightLabs/edgelimit@master` directly into any GitHub Actions workflow:

```yaml
- name: Rate limit CI step
  uses: TheMoonlightLabs/edgelimit@master
  with:
    key: ${{ github.repository }}
    max-requests: '20'
    window-seconds: '60'
```

- `GET /` — Interactive testing workbench.
- `GET /health` — Service status and uptime.
- `POST /api/rate-limit` — Consume points for a key against a sliding window.
  - Body: `{"key": "user_123", "max_requests": 5, "window_seconds": 10}`
  - Response `200`: `{"allowed": true, "remaining": 4, "retry_after": 0.0, "key": "user_123"}`
  - Response `429`: `{"allowed": false, "remaining": 0, "retry_after": 7.42, "key": "user_123"}`
- `POST /api/cache/put` — Store value in TTL LRU cache.
  - Body: `{"key": "item_1", "value": {"any": "json"}, "ttl_seconds": 60, "capacity": 100}`
- `GET /api/cache/get?key=item_1` — Retrieve cached value.
- `GET /SKILL.md` — Autonomous agent protocol integration guide.
- `GET /openapi.json` — Complete OpenAPI 3.1 specification.
