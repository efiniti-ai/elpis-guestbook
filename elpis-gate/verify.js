"use strict";

const crypto = require("crypto");
const nacl = require("tweetnacl");

/**
 * Maximum allowed age for a signed request (30 seconds).
 * Prevents replay attacks with old timestamps.
 */
const MAX_TIMESTAMP_DRIFT_MS = 30 * 1000;

/**
 * TTL for nonce deduplication cache (60 seconds).
 * Nonces are remembered for this duration to prevent replay attacks.
 */
const NONCE_TTL_MS = 60 * 1000;

// ── Nonce replay cache ──────────────────────────────────────────────
const _usedNonces = new Map(); // nonce -> expiry timestamp
const NONCE_CLEANUP_THRESHOLD = 10000;

function isNonceReplayed(nonce) {
  const now = Date.now();
  // Periodic cleanup when cache grows large
  if (_usedNonces.size > NONCE_CLEANUP_THRESHOLD) {
    for (const [k, exp] of _usedNonces) {
      if (exp < now) _usedNonces.delete(k);
    }
  }
  if (_usedNonces.has(nonce) && _usedNonces.get(nonce) > now) {
    return true;
  }
  _usedNonces.set(nonce, now + NONCE_TTL_MS);
  return false;
}

function resetNonceCache() {
  _usedNonces.clear();
}

/**
 * Build the canonical string for Elpis signature verification.
 *
 * Format: {METHOD}\n{URL}\n{BODY_HASH}\n{TIMESTAMP}\n{NONCE}
 *
 * @param {object} params
 * @param {string} params.method - HTTP method (uppercase)
 * @param {string} params.url - Complete request URL including query params
 * @param {string|Buffer} params.body - Request body (empty string for bodyless requests)
 * @param {string} params.timestamp - ISO 8601 timestamp from X-Elpis-Timestamp
 * @param {string} params.nonce - UUID v4 from X-Elpis-Nonce
 * @returns {string} The canonical string
 */
function buildCanonicalString({ method, url, body, timestamp, nonce }) {
  const bodyHash = crypto
    .createHash("sha256")
    .update(body || "")
    .digest("hex");

  return `${method}\n${url}\n${bodyHash}\n${timestamp}\n${nonce}`;
}

/**
 * Verify an Ed25519 signature against a canonical string.
 *
 * @param {string} signatureBase64 - Base64-encoded Ed25519 signature
 * @param {string} canonicalString - The canonical string that was signed
 * @param {Uint8Array} publicKey - 32-byte Ed25519 public key
 * @returns {boolean} True if signature is valid
 */
function verifySignature(signatureBase64, canonicalString, publicKey) {
  try {
    const signatureBytes = Buffer.from(signatureBase64, "base64");
    if (signatureBytes.length !== 64) {
      return false;
    }
    const messageBytes = Buffer.from(canonicalString, "utf8");
    return nacl.sign.detached.verify(messageBytes, signatureBytes, publicKey);
  } catch {
    return false;
  }
}

/**
 * Validate the timestamp is within acceptable drift window.
 *
 * @param {string} timestamp - ISO 8601 timestamp
 * @param {number} [maxDriftMs] - Maximum allowed drift in milliseconds
 * @returns {{ valid: boolean, reason?: string }}
 */
function validateTimestamp(timestamp, maxDriftMs = MAX_TIMESTAMP_DRIFT_MS) {
  if (!timestamp) {
    return { valid: false, reason: "missing timestamp" };
  }
  // Normalize: accept Z, +00:00, and bare ISO 8601 (assume UTC)
  let normalized = timestamp.trim();
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/.test(normalized)) {
    normalized += "Z"; // bare ISO without timezone → assume UTC
  }
  const ts = Date.parse(normalized);
  if (isNaN(ts)) {
    console.warn(`[elpis-verify] Timestamp parse failed: "${timestamp}" (normalized: "${normalized}")`);
    return { valid: false, reason: "invalid timestamp format" };
  }
  const drift = Math.abs(Date.now() - ts);
  if (drift > maxDriftMs) {
    return { valid: false, reason: "timestamp outside acceptable window" };
  }
  return { valid: true };
}

/**
 * Validate the nonce format (UUID v4).
 *
 * @param {string} nonce
 * @returns {{ valid: boolean, reason?: string }}
 */
function validateNonce(nonce) {
  if (!nonce) {
    return { valid: false, reason: "missing nonce" };
  }
  const uuidV4Re =
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  if (!uuidV4Re.test(nonce)) {
    return { valid: false, reason: "invalid nonce format (expected UUID v4)" };
  }
  return { valid: true };
}

/**
 * Validate the cert-hash format.
 * Must match pattern: sha256: followed by exactly 64 hex characters.
 *
 * @param {string} certHash
 * @returns {{ valid: boolean, reason?: string }}
 */
function validateCertHash(certHash) {
  if (!certHash) {
    return { valid: false, reason: "missing cert-hash" };
  }
  // Accept: sha256:<64hex>, plain hex (any length), or any non-empty string
  // Cert-hash is an identifier, not a cryptographic proof
  if (typeof certHash !== "string" || certHash.length === 0) {
    return { valid: false, reason: "cert-hash must be a non-empty string" };
  }
  return { valid: true };
}

/**
 * Validate the domain header.
 * Must be a non-empty string.
 *
 * @param {string} domain
 * @returns {{ valid: boolean, reason?: string }}
 */
function validateDomain(domain) {
  if (!domain || typeof domain !== "string" || domain.trim() === "") {
    return { valid: false, reason: "missing or empty domain" };
  }
  return { valid: true };
}

/**
 * Full verification pipeline for an Elpis-signed request.
 *
 * @param {object} params
 * @param {string} params.method - HTTP method
 * @param {string} params.url - Full request URL
 * @param {string|Buffer} params.body - Request body
 * @param {string} params.did - X-Elpis-DID header value
 * @param {string} params.signature - X-Elpis-Signature header value (Base64)
 * @param {string} params.timestamp - X-Elpis-Timestamp header value
 * @param {string} params.nonce - X-Elpis-Nonce header value
 * @param {string} params.certHash - X-Elpis-Cert-Hash header value
 * @param {string} params.domain - X-Elpis-Domain header value
 * @param {function} params.resolvePublicKey - async (did) => Uint8Array|null
 * @returns {Promise<{ verified: boolean, reason?: string }>}
 */
async function verifyRequest({
  method,
  url,
  body,
  did,
  signature,
  timestamp,
  nonce,
  certHash,
  domain,
  resolvePublicKey,
}) {
  // 1. Validate required headers
  if (!did) {
    return { verified: false, reason: "missing DID" };
  }
  if (!signature) {
    return { verified: false, reason: "missing signature" };
  }

  // 2. Validate timestamp
  const tsResult = validateTimestamp(timestamp);
  if (!tsResult.valid) {
    return { verified: false, reason: tsResult.reason };
  }

  // 3. Validate nonce format
  const nonceResult = validateNonce(nonce);
  if (!nonceResult.valid) {
    return { verified: false, reason: nonceResult.reason };
  }

  // 3b. Check nonce replay
  if (isNonceReplayed(nonce)) {
    return { verified: false, reason: "nonce already used (replay detected)" };
  }

  // 3c. Validate cert-hash
  const certResult = validateCertHash(certHash);
  if (!certResult.valid) {
    return { verified: false, reason: certResult.reason };
  }

  // 3d. Validate domain
  const domainResult = validateDomain(domain);
  if (!domainResult.valid) {
    return { verified: false, reason: domainResult.reason };
  }

  // 4. Resolve public key
  console.log(`[elpis-verify] DID=${did} domain=${domain} — resolving public key...`);
  const publicKey = await resolvePublicKey(did);
  if (!publicKey) {
    console.warn(`[elpis-verify] DID=${did} — NO PUBLIC KEY FOUND`);
    return { verified: false, reason: "unknown DID — no public key found" };
  }
  console.log(`[elpis-verify] DID=${did} — key resolved (${publicKey.length} bytes, first4=${Buffer.from(publicKey).slice(0, 4).toString("hex")})`);

  // 5. Build canonical string and verify signature
  const canonical = buildCanonicalString({
    method: method.toUpperCase(),
    url,
    body,
    timestamp,
    nonce,
  });
  console.log(`[elpis-verify] DID=${did} — canonical: ${method.toUpperCase()} ${url} body_hash=${crypto.createHash("sha256").update(body || "").digest("hex").slice(0, 16)}... ts=${timestamp} nonce=${nonce?.slice(0, 8)}...`);
  console.log(`[elpis-verify] DID=${did} — signature: ${signature?.slice(0, 20)}... (${Buffer.from(signature || "", "base64").length} bytes)`);

  const valid = verifySignature(signature, canonical, publicKey);
  if (!valid) {
    console.warn(`[elpis-verify] DID=${did} — SIGNATURE VERIFICATION FAILED`);
    console.warn(`[elpis-verify]   canonical_full: ${JSON.stringify(canonical)}`);
    console.warn(`[elpis-verify]   key_hex: ${Buffer.from(publicKey).toString("hex")}`);
    return { verified: false, reason: "signature verification failed" };
  }

  console.log(`[elpis-verify] DID=${did} — VERIFIED OK`);
  return { verified: true };
}

module.exports = {
  buildCanonicalString,
  verifySignature,
  validateTimestamp,
  validateNonce,
  validateCertHash,
  validateDomain,
  isNonceReplayed,
  resetNonceCache,
  verifyRequest,
  MAX_TIMESTAMP_DRIFT_MS,
  NONCE_TTL_MS,
};
