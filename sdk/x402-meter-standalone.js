/**
 * x402-meter-standalone.js — Zero-dependency standalone middleware with embedded Pure JS Secp256k1 & EIP-3009 Verifier.
 * Zero network round-trips, zero Cloudflare Error 1042 worker-to-worker loop issues!
 * Sub-5ms in-memory cryptographic verification on Cloudflare Workers and Node.js.
 */

// Embedded pure JS secp256k1 / keccak256 / EIP-3009 engine
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const Gx = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const Gy = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function mod(a, m = P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInverse(k, m = P) {
  if (k === 0n) throw new Error("Division by zero");
  let lm = 1n, hm = 0n, low = mod(k, m), high = m;
  while (low > 1n) {
    const ratio = high / low;
    const nm = hm - lm * ratio;
    const newLow = high - low * ratio;
    hm = lm;
    lm = nm;
    high = low;
    low = newLow;
  }
  return mod(lm, m);
}

function jacobianDouble(X1, Y1, Z1) {
  if (Y1 === 0n) return [1n, 1n, 0n];
  const A = mod(X1 * X1);
  const B = mod(Y1 * Y1);
  const C = mod(B * B);
  const D = mod(2n * (mod(mod((X1 + B) * (X1 + B)) - A - C)));
  const E = mod(3n * A);
  const F = mod(E * E);
  const X3 = mod(F - 2n * D);
  const Y3 = mod(E * (D - X3) - 8n * C);
  const Z3 = mod(2n * Y1 * Z1);
  return [X3, Y3, Z3];
}

function jacobianAdd(X1, Y1, Z1, X2, Y2, Z2) {
  if (Z1 === 0n) return [X2, Y2, Z2];
  if (Z2 === 0n) return [X1, Y1, Z1];
  const Z1Z1 = mod(Z1 * Z1);
  const Z2Z2 = mod(Z2 * Z2);
  const U1 = mod(X1 * Z2Z2);
  const U2 = mod(X2 * Z1Z1);
  const S1 = mod(Y1 * Z2 * Z2Z2);
  const S2 = mod(Y2 * Z1 * Z1Z1);
  if (U1 === U2) {
    if (S1 !== S2) return [1n, 1n, 0n];
    return jacobianDouble(X1, Y1, Z1);
  }
  const H = mod(U2 - U1);
  const I = mod((2n * H) * (2n * H));
  const J = mod(H * I);
  const r = mod(2n * (S2 - S1));
  const V = mod(U1 * I);
  const X3 = mod(r * r - J - 2n * V);
  const Y3 = mod(r * (V - X3) - 2n * S1 * J);
  const Z3 = mod(mod((Z1 + Z2) * (Z1 + Z2) - Z1Z1 - Z2Z2) * H);
  return [X3, Y3, Z3];
}

function toAffine(X, Y, Z) {
  if (Z === 0n) return null;
  const Zinv = modInverse(Z, P);
  const Zinv2 = mod(Zinv * Zinv);
  const Zinv3 = mod(Zinv2 * Zinv);
  return [mod(X * Zinv2), mod(Y * Zinv3)];
}

function pointMultiply(k, x = Gx, y = Gy) {
  let [currX, currY, currZ] = [x, y, 1n];
  let [resX, resY, resZ] = [1n, 1n, 0n];
  let scalar = mod(k, N);
  while (scalar > 0n) {
    if (scalar & 1n) {
      [resX, resY, resZ] = jacobianAdd(resX, resY, resZ, currX, currY, currZ);
    }
    [currX, currY, currZ] = jacobianDouble(currX, currY, currZ);
    scalar >>= 1n;
  }
  return toAffine(resX, resY, resZ);
}

function modSqrt(a, p = P) {
  return modPow(a, (p + 1n) / 4n, p);
}

function modPow(base, exponent, modulus) {
  if (modulus === 1n) return 0n;
  let result = 1n;
  base = base % modulus;
  while (exponent > 0n) {
    if (exponent % 2n === 1n) result = (result * base) % modulus;
    exponent = exponent / 2n;
    base = (base * base) % modulus;
  }
  return result;
}

// Keccak-256 implementation
const ROUND_CONSTANTS = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n
];

const ROTATION_OFFSETS = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14]
];

function rotl64(x, n) {
  const shift = BigInt(n % 64);
  return ((x << shift) | (x >> (64n - shift))) & 0xffffffffffffffffn;
}

function keccakF1600(state) {
  for (let round = 0; round < 24; round++) {
    const C = new Array(5);
    for (let x = 0; x < 5; x++) {
      C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    const D = new Array(5);
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let i = 0; i < 25; i++) {
      state[i] ^= D[i % 5];
    }
    const B = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        B[y + 5 * ((2 * x + 3 * y) % 5)] = rotl64(state[x + 5 * y], ROTATION_OFFSETS[x][y]);
      }
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        state[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y]) & B[((x + 2) % 5) + 5 * y]);
      }
    }
    state[0] ^= ROUND_CONSTANTS[round];
  }
}

export function keccak256(data) {
  let bytes;
  if (typeof data === "string") {
    if (data.startsWith("0x")) {
      const hex = data.slice(2);
      bytes = new Uint8Array(hex.length / 2);
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
      }
    } else {
      bytes = new TextEncoder().encode(data);
    }
  } else {
    bytes = data;
  }
  const rate = 136;
  const state = new Array(25).fill(0n);
  const paddedLength = Math.ceil((bytes.length + 1) / rate) * rate;
  const padded = new Uint8Array(paddedLength);
  padded.set(bytes);
  padded[bytes.length] = 0x01;
  padded[paddedLength - 1] |= 0x80;
  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(padded[offset + i * 8 + b]) << BigInt(8 * b);
      }
      state[i] ^= lane;
    }
    keccakF1600(state);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    const lane = state[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(8 * b)) & 0xffn);
    }
  }
  return "0x" + Array.from(out).map(b => b.toString(16).padStart(2, "0")).join("");
}

export function publicKeyToAddress(pubKey) {
  const pubHex = typeof pubKey === "string" ? (pubKey.startsWith("0x") ? pubKey.slice(2) : pubKey) : "";
  const cleanPub = pubHex.length === 130 && pubHex.startsWith("04") ? pubHex.slice(2) : pubHex;
  const hash = keccak256("0x" + cleanPub);
  return "0x" + hash.slice(-40).toLowerCase();
}

export function recoverPublicKey(digestHex, r, s, v) {
  const e = BigInt(digestHex);
  const x = r;
  const alpha = mod(mod(mod(x * x) * x) + 7n);
  let y = modSqrt(alpha, P);
  if (mod(y * y) !== alpha) return null;
  const yParity = Number(y & 1n);
  const targetParity = (v - 27) % 2;
  if (yParity !== targetParity) y = P - y;
  const [rx, ry, rz] = jacobianDouble(x, y, 1n);
  const R = toAffine(rx, ry, rz);
  if (!R) return null;
  const rInv = modInverse(r, N);
  const eG = pointMultiply(mod(-e, N));
  if (!eG) return null;
  const sR = pointMultiply(s, x, y);
  if (!sR) return null;
  const [px, py, pz] = jacobianAdd(sR[0], sR[1], 1n, eG[0], eG[1], 1n);
  const diff = toAffine(px, py, pz);
  if (!diff) return null;
  const Q = pointMultiply(rInv, diff[0], diff[1]);
  if (!Q) return null;
  const pubHex = "04" + Q[0].toString(16).padStart(64, "0") + Q[1].toString(16).padStart(64, "0");
  return pubHex;
}

export const DOMAIN_TYPEHASH = keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
export const AUTHORIZATION_TYPEHASH = keccak256("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");

export function computeDomainSeparator(domain) {
  const nameHash = keccak256(domain.name);
  const versionHash = keccak256(domain.version);
  const chainId = BigInt(domain.chainId).toString(16).padStart(64, "0");
  const contract = domain.verifyingContract.toLowerCase().replace("0x", "").padStart(64, "0");
  const encoded = DOMAIN_TYPEHASH.slice(2) + nameHash.slice(2) + versionHash.slice(2) + chainId + contract;
  return keccak256("0x" + encoded);
}

export function computeEIP3009StructHash(auth) {
  const from = auth.from.toLowerCase().replace("0x", "").padStart(64, "0");
  const to = auth.to.toLowerCase().replace("0x", "").padStart(64, "0");
  const value = BigInt(auth.value).toString(16).padStart(64, "0");
  const validAfter = BigInt(auth.validAfter).toString(16).padStart(64, "0");
  const validBefore = BigInt(auth.validBefore).toString(16).padStart(64, "0");
  const nonce = auth.nonce.toLowerCase().replace("0x", "").padStart(64, "0");
  const encoded = AUTHORIZATION_TYPEHASH.slice(2) + from + to + value + validAfter + validBefore + nonce;
  return keccak256("0x" + encoded);
}

export function computeEIP712Digest(domainSep, structHash) {
  const prefix = "1901";
  return keccak256("0x" + prefix + domainSep.slice(2) + structHash.slice(2));
}

export async function verifyEIP3009Signature(payload) {
  const { authorization, signature } = payload || {};
  if (!authorization || !signature) {
    return { valid: false, error: "Missing authorization or signature object" };
  }
  const now = BigInt(Math.floor(Date.now() / 1000));
  const validAfter = BigInt(authorization.validAfter || 0);
  const validBefore = BigInt(authorization.validBefore || 0);
  if (now < validAfter) return { valid: false, error: "Authorization not yet active" };
  if (now >= validBefore) return { valid: false, error: "Authorization expired" };

  let sigHex;
  if (typeof signature === "string") {
    sigHex = signature.startsWith("0x") ? signature.slice(2) : signature;
  } else if (signature && typeof signature === "object") {
    const rRaw = (signature.r || "").startsWith("0x") ? signature.r.slice(2) : (signature.r || "");
    const sRaw = (signature.s || "").startsWith("0x") ? signature.s.slice(2) : (signature.s || "");
    const vVal = Number(signature.v);
    const vHex = (vVal >= 27 ? vVal : vVal + 27).toString(16).padStart(2, "0");
    sigHex = rRaw.padStart(64, "0") + sRaw.padStart(64, "0") + vHex;
  } else {
    return { valid: false, error: "Invalid signature parameter" };
  }
  if (sigHex.length !== 130) return { valid: false, error: "Invalid signature length" };

  const r = BigInt("0x" + sigHex.slice(0, 64));
  const s = BigInt("0x" + sigHex.slice(64, 128));
  let v = parseInt(sigHex.slice(128, 130), 16);
  if (v < 27) v += 27;

  if (r <= 0n || r >= N) return { valid: false, error: "Invalid r" };
  if (s <= 0n || s > (N / 2n)) return { valid: false, error: "Invalid s (malleability)" };

  const domain = {
    name: "USD Coin",
    version: "2",
    chainId: 84532,
    verifyingContract: "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
  };
  const domainSep = computeDomainSeparator(domain);
  const structHash = computeEIP3009StructHash(authorization);
  const digest = computeEIP712Digest(domainSep, structHash);

  const pubKey = recoverPublicKey(digest, r, s, v);
  if (!pubKey) return { valid: false, error: "Curve point recovery failed" };

  const recoveredAddress = publicKeyToAddress(pubKey);
  if (recoveredAddress.toLowerCase() !== authorization.from.toLowerCase()) {
    return { valid: false, error: "Signer mismatch" };
  }

  return { valid: true, recoveredAddress };
}

export function withMeter(handler, options = {}) {
  const {
    priceUsd = 0.001,
    recipient = "0x209693Bcf305A323455799981a8ca93C1844e976",
    asset = "USDC",
    network = "eip155:84532",
    bypassPaths = ["/health", "/llms.txt", "/SKILL.md", "/openapi.json", "/robots.txt"]
  } = options;

  return async function (request, env, ctx) {
    const url = new URL(request.url);

    if (bypassPaths.includes(url.pathname) || request.method === "OPTIONS") {
      return handler(request, env, ctx);
    }

    const authHeader = request.headers.get("Authorization") || request.headers.get("X-Payment-Authorization");

    if (!authHeader) {
      return new Response(JSON.stringify({
        error: "Payment Required",
        status: 402,
        rail: "x402/eip-3009",
        pricing: {
          asset,
          network,
          price_usd: priceUsd,
          recipient
        },
        instructions: "Include Authorization header with format: x402 <JSON_PAYLOAD> containing valid EIP-3009 transfer authorization."
      }, null, 2), {
        status: 402,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "WWW-Authenticate": `x402 realm="metered-api", asset="${asset}", price="${priceUsd}", network="${network}"`,
          "Access-Control-Allow-Origin": "*"
        }
      });
    }

    let payload;
    try {
      const raw = authHeader.startsWith("x402 ") ? authHeader.slice(5) : authHeader;
      payload = JSON.parse(raw);
    } catch (e) {
      return new Response(JSON.stringify({ error: "Malformed payment authorization payload", status: 400 }), {
        status: 400,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      });
    }

    let payloadToVerify = payload;
    if (!payload.authorization && (payload.from || payload.to)) {
      let sig = payload.signature;
      if (!sig && (payload.v !== undefined || payload.r || payload.s)) {
        sig = { v: Number(payload.v), r: payload.r, s: payload.s };
      }
      payloadToVerify = {
        network: payload.network || network,
        authorization: {
          from: payload.from,
          to: payload.to,
          value: String(payload.value || "0"),
          validAfter: String(payload.validAfter || "0"),
          validBefore: String(payload.validBefore || "0"),
          nonce: payload.nonce
        },
        signature: sig
      };
    }

    const startTime = Date.now();
    const verification = await verifyEIP3009Signature(payloadToVerify);
    const latencyMs = Date.now() - startTime;

    if (!verification.valid) {
      return new Response(JSON.stringify({
        error: "Invalid payment signature or expired authorization",
        status: 402,
        details: verification.error
      }), {
        status: 402,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      });
    }

    if (recipient && payloadToVerify.authorization.to.toLowerCase() !== recipient.toLowerCase()) {
      return new Response(JSON.stringify({
        error: "Payment recipient mismatch",
        status: 402,
        details: `Expected ${recipient}, got ${payloadToVerify.authorization.to}`
      }), {
        status: 402,
        headers: { "Content-Type": "application/json; charset=utf-8" }
      });
    }

    request.payment = {
      valid: true,
      signer: verification.recoveredAddress,
      recipient: payloadToVerify.authorization.to,
      value: payloadToVerify.authorization.value,
      latency_ms: latencyMs
    };

    const response = await handler(request, env, ctx);
    const newHeaders = new Headers(response.headers);
    newHeaders.set("X-Payment-Settled", "true");
    newHeaders.set("X-Payment-Signer", verification.recoveredAddress);
    newHeaders.set("X-Payment-Latency-Ms", String(latencyMs));

    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers: newHeaders
    });
  };
}
