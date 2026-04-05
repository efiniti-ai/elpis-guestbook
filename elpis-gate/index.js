"use strict";

const { verifyRequest } = require("./verify");
const { resolvePublicKey } = require("./key-registry");
const { isElpisAccept } = require("./accept");
const { elpisResponseSigner } = require("./response-signer");
const { elpisTrustCheckMiddleware } = require("./trust-check");
const { getTrustLevel, loadStore } = require("./trust-store");
const { resolveDidPublicKey } = require("./did-resolver");

/**
 * Express middleware that performs Ed25519 signature verification
 * on incoming Elpis agent requests.
 *
 * Requests with valid Elpis headers (DID, Signature, Timestamp, Nonce)
 * and Accept: application/elpis+json are verified cryptographically.
 * Invalid signatures result in a 403 response.
 * Valid signatures set req.elpis.verified = true.
 *
 * Non-Elpis requests (no DID/Signature or no elpis+json Accept) pass through.
 *
 * @param {object} [options]
 * @param {function} [options.resolveKey] - Custom key resolver (did) => Uint8Array|null
 * @param {RegExp} [options.staticPattern] - Pattern to bypass for static assets
 * @returns {function} Express middleware
 */
function elpisVerifyMiddleware(options = {}) {
  const resolveKey = options.resolveKey || resolvePublicKey;
  const staticPattern =
    options.staticPattern ||
    /\.(js|css|svg|png|jpg|jpeg|gif|ico|woff2?|ttf|eot|map|webp|avif|pdf)$/i;

  return async (req, res, next) => {
    // Skip static assets
    if (staticPattern.test(req.path) || req.path.startsWith("/_next")) {
      return next();
    }

    // Deduplicate Elpis headers (proxy may duplicate them as comma-separated)
    const h = (name) => { const v = req.headers[name]; return v ? String(v).split(",")[0].trim() : undefined; };

    const did = h("x-elpis-did");
    const sig = h("x-elpis-signature");

    // Non-Elpis requests pass through (DID + Signature required, Accept header is NOT checked here —
    // isElpisAccept is only used for content delivery, not for signature verification)
    if (!did || !sig) {
      return next();
    }

    const timestamp = h("x-elpis-timestamp");
    const nonce = h("x-elpis-nonce");
    const certHash = h("x-elpis-cert-hash");
    const domain = h("x-elpis-domain");
    const account = h("x-elpis-account"); // XRPL r-address for ledger lookup

    // Check that ALL required Elpis headers are present
    const missingHeaders = [];
    if (!timestamp) missingHeaders.push("X-Elpis-Timestamp");
    if (!nonce) missingHeaders.push("X-Elpis-Nonce");
    if (!certHash) missingHeaders.push("X-Elpis-Cert-Hash");
    if (!domain) missingHeaders.push("X-Elpis-Domain");

    if (missingHeaders.length > 0) {
      console.warn(`[elpis-gate] Missing required headers: ${missingHeaders.join(", ")}`);
      res.setHeader("Content-Type", "application/elpis+json");
      return res.status(400).json({
        elpis_content: "1.0",
        error: "missing_required_headers",
        missing: missingHeaders,
      });
    }

    // Reconstruct the full URL the client signed (requires trust proxy)
    const fullUrl = `${req.protocol}://${req.get("host")}${req.originalUrl}`;

    // Use raw body bytes for hash (must match what the proxy signed)
    const body = req.rawBody ? req.rawBody.toString() : "";

    const result = await verifyRequest({
      method: req.method,
      url: fullUrl,
      body,
      did,
      signature: sig,
      timestamp,
      nonce,
      certHash,
      domain,
      resolvePublicKey: (d) => resolveKey(d, domain, account),
    });

    if (!result.verified) {
      console.warn(`[elpis-gate] Verification failed for DID=${did}: ${result.reason}`);
      res.setHeader("Content-Type", "application/elpis+json");
      return res.status(403).json({
        elpis_content: "1.0",
        error: "signature_verification_failed",
      });
    }

    // Mark request as verified
    req.elpis = req.elpis || {};
    req.elpis.verified = true;
    req.elpis.did = did;

    next();
  };
}

module.exports = {
  elpisVerifyMiddleware,
  isElpisAccept,
  elpisResponseSigner,
  elpisTrustCheckMiddleware,
  getTrustLevel,
  loadStore,
  resolveDidPublicKey,
};
