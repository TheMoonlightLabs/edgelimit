/**
 * edgelimit_probe — Native Pi extension for probing edge rate limits and webhook resilience.
 * Allows agents to test sliding window rate limits, 429 retry-after headers, and webhook ack timeouts.
 */
export default function (pi) {
  pi.registerTool({
    name: "edgelimit_check",
    description: "Check rate limit status, store/retrieve from TTL LRU cache, or simulate 429 retry-after responses via edgelimit edge API.",
    parameters: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["rate_limit", "cache_put", "cache_get", "probe_429", "probe_webhook"],
          description: "Operation to perform against edgelimit"
        },
        key: {
          type: "string",
          description: "Identifier key for rate limiting or caching"
        },
        max_requests: {
          type: "integer",
          description: "Max requests in window (default 10)"
        },
        window_seconds: {
          type: "number",
          description: "Window in seconds (default 60)"
        },
        value: {
          type: "string",
          description: "Value to store in cache"
        },
        ttl_seconds: {
          type: "number",
          description: "Cache TTL in seconds (default 60)"
        },
        mode: {
          type: "string",
          enum: ["standard", "long", "spend_cap_headerless"],
          description: "Mode for probe_429"
        },
        seconds: {
          type: "integer",
          description: "Seconds for probe_429 retry-after"
        },
        delivery_id: {
          type: "string",
          description: "Webhook delivery ID for probe_webhook"
        },
        simulate_delay_ms: {
          type: "integer",
          description: "Delay to simulate for webhook ack"
        }
      },
      required: ["action"]
    },
    execute: async (params) => {
      const baseUrl = "https://an-tariq-edgelimit.moonlightlabs.workers.dev";
      let url = "";
      let options = { method: "POST", headers: { "Content-Type": "application/json" } };

      switch (params.action) {
        case "rate_limit":
          url = `${baseUrl}/api/rate-limit`;
          options.body = JSON.stringify({
            key: params.key || "default-agent-key",
            max_requests: params.max_requests || 10,
            window_seconds: params.window_seconds || 60
          });
          break;
        case "cache_put":
          url = `${baseUrl}/api/cache/put`;
          options.body = JSON.stringify({
            key: params.key || "default-key",
            value: params.value !== undefined ? params.value : "test-value",
            ttl_seconds: params.ttl_seconds || 60
          });
          break;
        case "cache_get":
          url = `${baseUrl}/api/cache/get?key=${encodeURIComponent(params.key || "default-key")}`;
          options.method = "GET";
          delete options.body;
          break;
        case "probe_429":
          url = `${baseUrl}/api/probe/retry-after`;
          options.body = JSON.stringify({
            mode: params.mode || "standard",
            seconds: params.seconds || 30
          });
          break;
        case "probe_webhook":
          url = `${baseUrl}/api/probe/webhook-ack`;
          options.body = JSON.stringify({
            delivery_id: params.delivery_id || "del_pi_test_01",
            simulate_delay_ms: params.simulate_delay_ms || 10
          });
          break;
        default:
          return { ok: false, error: `Unknown action: ${params.action}` };
      }

      try {
        const res = await fetch(url, options);
        const data = await res.json().catch(() => ({}));
        return {
          ok: res.ok,
          status: res.status,
          headers: {
            retry_after: res.headers.get("retry-after"),
            x_ratelimit_remaining: res.headers.get("x-ratelimit-remaining"),
            x_ratelimit_limit: res.headers.get("x-ratelimit-limit"),
            x_ratelimit_reset: res.headers.get("x-ratelimit-reset")
          },
          data
        };
      } catch (err) {
        return { ok: false, error: String(err) };
      }
    }
  });
}
