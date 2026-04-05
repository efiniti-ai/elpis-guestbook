"use strict";

const nacl = require("tweetnacl");

/**
 * Express middleware that signs outgoing Elpis responses with Ed25519.
 *
 * Implements Section 10.5 (Bidirectional Identity) of the Elpis Protocol:
 * the server proves its identity by signing response bodies, allowing
 * agents to verify they are communicating with the authentic service.
 *
 * Configuration via environment variables:
 *   - ELPIS_SERVICE_DID: The server's DID (e.g. "did:xrpl:rFiniti...#website")
 *   - ELPIS_SERVICE_PRIVATE_KEY: Base64-encoded Ed25519 64-byte secret key
 *
 * If either variable is missing, the middleware degrades to a no-op
 * passthrough (logs a warning, does not crash).
 *
 * Only responses with Content-Type "application/elpis+json" are signed.
 * All other responses pass through unmodified.
 *
 * Signed headers added:
 *   - X-Elpis-Service-DID: the service DID
 *   - X-Elpis-Response-Signature: Base64-encoded Ed25519 detached signature
 *   - X-Elpis-Response-Timestamp: ISO 8601 timestamp of signing
 *
 * Canonical string format: "{RESPONSE_BODY_JSON}\n{TIMESTAMP}"
 *
 * @returns {function} Express middleware
 */
function elpisResponseSigner() {
  const serviceDid = process.env.ELPIS_SERVICE_DID;
  const keyBase64 = process.env.ELPIS_SERVICE_PRIVATE_KEY;

  if (!serviceDid || !keyBase64) {
    console.warn(
      "[elpis-gate] Response signing disabled: ELPIS_SERVICE_DID or ELPIS_SERVICE_PRIVATE_KEY not set",
    );
    return (_req, _res, next) => next();
  }

  const secretKey = new Uint8Array(Buffer.from(keyBase64, "base64"));
  if (secretKey.length !== 64) {
    console.error(
      "[elpis-gate] Invalid service key length (expected 64 bytes)",
    );
    return (_req, _res, next) => next();
  }

  console.log(
    `[elpis-gate] Response signing enabled for DID: ${serviceDid}`,
  );

  return (_req, res, next) => {
    const originalJson = res.json.bind(res);

    res.json = function (body) {
      const contentType = res.getHeader("Content-Type") || "";
      if (
        typeof contentType === "string" &&
        contentType.includes("application/elpis+json")
      ) {
        const bodyStr = JSON.stringify(body);
        const timestamp = new Date().toISOString();
        const canonical = `${bodyStr}\n${timestamp}`;
        const sig = nacl.sign.detached(
          Buffer.from(canonical, "utf8"),
          secretKey,
        );

        res.setHeader("X-Elpis-Service-DID", serviceDid);
        res.setHeader(
          "X-Elpis-Response-Signature",
          Buffer.from(sig).toString("base64"),
        );
        res.setHeader("X-Elpis-Response-Timestamp", timestamp);
      }
      return originalJson(body);
    };

    next();
  };
}

module.exports = { elpisResponseSigner };
