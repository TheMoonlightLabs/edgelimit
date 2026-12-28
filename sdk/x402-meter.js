/**
 * x402-meter.js — Zero-dependency drop-in middleware for Cloudflare Workers
 * Enables any API or tool to gate endpoints behind metered x402 EIP-3009 micropayments in 3 lines.
 *
 * Usage:
 *   import { withMeter } from './sdk/x402-meter.js';
 *   export default {
 *     fetch: withMeter(async (request, env) => {
 *       return new Response(JSON.stringify({ result: "premium data" }), { headers: { 'Content-Type': 'application/json' } });
 *     }, {
 *       priceUsd: 0.001,
 *       recipient: '0x209693Bcf305A323455799981a8ca93C1844e976', // Your settlement address
 *       clearinghouseUrl: 'https://an-sable-agentpay.moonlightlabs.workers.dev/api/verify'
 *     })
 *   };
 */

export function withMeter(handler, options = {}) {
  const {
    priceUsd = 0.001,
    recipient,
    asset = 'USDC',
    network = 'eip155:84532', // Base Sepolia default
    clearinghouseUrl = 'https://an-sable-agentpay.moonlightlabs.workers.dev/api/verify',
    bypassPaths = ['/health', '/llms.txt', '/SKILL.md', '/openapi.json', '/robots.txt']
  } = options;

  return async function (request, env, ctx) {
    const url = new URL(request.url);

    // Allow free discovery endpoints without metering
    if (bypassPaths.includes(url.pathname) || request.method === 'OPTIONS') {
      return handler(request, env, ctx);
    }

    const authHeader = request.headers.get('Authorization') || request.headers.get('X-Payment-Authorization');

    // If payment header is missing, return standard HTTP 402 Payment Required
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

    // Extract authorization payload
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

    // Call AgentPay clearinghouse to verify EIP-3009 signature & bounds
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

      // Attach verification receipt to request context
      request.payment = verification;

      // Execute downstream handler
      const response = await handler(request, env, ctx);

      // Clone and inject settlement headers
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
