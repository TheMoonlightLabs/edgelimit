import { test, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import workerExport, { SlidingWindowLimiter, TTLLRUCache } from '../worker.js';

describe('SlidingWindowLimiter Engine', () => {
  it('allows requests up to maxRequests within window', () => {
    const limiter = new SlidingWindowLimiter(3, 10);
    const key = 'user_test_1';
    const now = 1000;

    const r1 = limiter.allow(key, now);
    assert.equal(r1.allowed, true);
    assert.equal(r1.remaining, 2);

    const r2 = limiter.allow(key, now + 1);
    assert.equal(r2.allowed, true);
    assert.equal(r2.remaining, 1);

    const r3 = limiter.allow(key, now + 2);
    assert.equal(r3.allowed, true);
    assert.equal(r3.remaining, 0);

    const r4 = limiter.allow(key, now + 3);
    assert.equal(r4.allowed, false);
    assert.equal(r4.remaining, 0);
    assert.ok(r4.retryAfter > 0);
  });

  it('slides window and frees slots when timestamps expire', () => {
    const limiter = new SlidingWindowLimiter(2, 5);
    const key = 'user_test_2';
    limiter.allow(key, 100);
    limiter.allow(key, 101);

    // At 102, limit reached
    assert.equal(limiter.allow(key, 102).allowed, false);

    // At 105.5, timestamp 100 has expired (105.5 - 5 = 100.5 > 100), but 101 is still active (101 > 100.5)
    assert.equal(limiter.remaining(key, 105.5), 1);

    // At 107, both 100 and 101 have expired (>5s in past)
    assert.equal(limiter.remaining(key, 107), 2);

    // Allow request at 107
    const r = limiter.allow(key, 107);
    assert.equal(r.allowed, true);
    assert.equal(r.remaining, 1);
  });

  it('handles zero or negative window/limit gracefully without crashing', () => {
    const limiter = new SlidingWindowLimiter(0, -5);
    const r = limiter.allow('k', 10);
    assert.equal(r.allowed, true);
    assert.equal(r.remaining, 0);
  });
});

describe('TTLLRUCache Engine', () => {
  it('stores and retrieves cached items before TTL expires', () => {
    const cache = new TTLLRUCache(10);
    cache.put('a', { hello: 'world' }, 10, 100);
    assert.deepEqual(cache.get('a', 105), { hello: 'world' });
  });

  it('evicts expired items on read', () => {
    const cache = new TTLLRUCache(10);
    cache.put('a', 'data', 5, 100);
    assert.equal(cache.get('a', 106), null);
  });

  it('enforces capacity eviction on least-recently used key', () => {
    const cache = new TTLLRUCache(2);
    cache.put('k1', 'v1', 60, 100);
    cache.put('k2', 'v2', 60, 101);

    // Access k1 so k2 becomes least recently used
    assert.equal(cache.get('k1', 102), 'v1');

    // Put k3, capacity 2 reached, k2 evicted
    cache.put('k3', 'v3', 60, 103);
    assert.equal(cache.get('k2', 104), null);
    assert.equal(cache.get('k1', 104), 'v1');
    assert.equal(cache.get('k3', 104), 'v3');
  });

  it('deletes keys with non-positive TTL', () => {
    const cache = new TTLLRUCache(5);
    cache.put('k', 'v', 60, 100);
    assert.equal(cache.get('k', 101), 'v');
    cache.put('k', 'v', 0, 102);
    assert.equal(cache.get('k', 103), null);
  });
});

describe('HTTP Worker Fail-Closed Endpoints', () => {
  const handler = workerExport.fetch;

  it('serves GET /health with 200 OK and expected schema', async () => {
    const req = new Request('http://localhost/health');
    const res = await handler(req);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, 'ok');
    assert.equal(data.service, 'edgelimit');
  });

  it('serves GET /openapi.json and GET /SKILL.md cleanly', async () => {
    const resOpenApi = await handler(new Request('http://localhost/openapi.json'));
    assert.equal(resOpenApi.status, 200);
    const openapi = await resOpenApi.json();
    assert.equal(openapi.openapi, '3.1.0');

    const resSkill = await handler(new Request('http://localhost/SKILL.md'));
    assert.equal(resSkill.status, 200);
    const skillText = await resSkill.text();
    assert.ok(skillText.includes('edgelimit'));
  });

  it('evaluates POST /api/rate-limit successfully', async () => {
    const req = new Request('http://localhost/api/rate-limit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: 'test_client_alpha', max_requests: 5, window_seconds: 15 })
    });
    const res = await handler(req);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.allowed, true);
    assert.equal(data.key, 'test_client_alpha');
  });

  it('guards POST /api/rate-limit against malformed JSON with 400 Bad Request', async () => {
    const req = new Request('http://localhost/api/rate-limit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"unclosed": '
    });
    const res = await handler(req);
    assert.equal(res.status, 400);
    const data = await res.json();
    assert.equal(data.error, 'malformed_json');
  });

  it('guards POST /api/rate-limit against null body with 400 Bad Request', async () => {
    const req = new Request('http://localhost/api/rate-limit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: 'null'
    });
    const res = await handler(req);
    assert.equal(res.status, 400);
  });

  it('stores and retrieves cache entries via HTTP API', async () => {
    const putReq = new Request('http://localhost/api/cache/put', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: 'cache_test_k1', value: { active: true }, ttl_seconds: 30 })
    });
    const putRes = await handler(putReq);
    assert.equal(putRes.status, 200);

    const getReq = new Request('http://localhost/api/cache/get?key=cache_test_k1');
    const getRes = await handler(getReq);
    assert.equal(getRes.status, 200);
    const data = await getRes.json();
    assert.equal(data.found, true);
    assert.deepEqual(data.value, { active: true });
  });

  it('handles POST /api/probe/retry-after standard and 6h hang simulations', async () => {
    const reqStd = new Request('http://localhost/api/probe/retry-after', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'standard', seconds: 12 })
    });
    const resStd = await handler(reqStd);
    assert.equal(resStd.status, 429);
    assert.equal(resStd.headers.get('Retry-After'), '12');

    const reqLong = new Request('http://localhost/api/probe/retry-after', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'long' })
    });
    const resLong = await handler(reqLong);
    assert.equal(resLong.status, 429);
    assert.equal(resLong.headers.get('Retry-After'), '21600');
  });

  it('handles POST /api/probe/webhook-ack deploy drop simulation with 503', async () => {
    const req = new Request('http://localhost/api/probe/webhook-ack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ delivery_id: 'wc_evt_456', fail_on_deploy: true })
    });
    const res = await handler(req);
    assert.equal(res.status, 503);
    const data = await res.json();
    assert.equal(data.ok, false);
    assert.equal(data.error, 'deploy_in_progress');
  });

  it('handles unknown paths or routes cleanly (402 or 404)', async () => {
    const req = new Request('http://localhost/unknown-edge-route');
    const res = await handler(req);
    // Non-whitelisted routes without x402 payment header return 402 from withMeter middleware, or 404 if bypassed
    assert.ok(res.status === 402 || res.status === 404);
  });
});
