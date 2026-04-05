"use strict";

const { getTrustLevel } = require("./trust-store");

/**
 * Express middleware that enforces trust levels on verified Elpis agents.
 *
 * Must be mounted AFTER elpisVerifyMiddleware() in the middleware chain.
 * Only acts on requests where req.elpis.verified === true (i.e. the
 * agent's signature has already been cryptographically validated).
 *
 * Behaviour per trust level:
 *   - blocked    -> 403 { error: "agent_blocked" }
 *   - suspicious -> sets req.elpis.trustLevel = "suspicious" (read-only)
 *   - trusted    -> sets req.elpis.trustLevel = "trusted"
 *   - unknown    -> sets req.elpis.trustLevel = "unknown" (default)
 *
 * Non-Elpis requests (no verification) pass through unmodified.
 *
 * @param {object} [options]
 * @param {function} [options.resolveTrust] - Custom resolver (did) => string
 * @returns {function} Express middleware
 */
function elpisTrustCheckMiddleware(options = {}) {
  const resolveTrust = options.resolveTrust || getTrustLevel;

  return (req, res, next) => {
    // Only act on verified Elpis requests
    if (!req.elpis || !req.elpis.verified) {
      return next();
    }

    const did = req.elpis.did;
    const trustLevel = resolveTrust(did);
    req.elpis.trustLevel = trustLevel;

    if (trustLevel === "blocked") {
      console.warn(`[trust-check] Blocked agent: DID=${did}`);
      res.setHeader("Content-Type", "application/elpis+json");
      return res.status(403).json({
        elpis_content: "1.0",
        error: "agent_blocked",
      });
    }

    if (trustLevel === "suspicious") {
      console.warn(`[trust-check] Suspicious agent (read-only): DID=${did}`);
    }

    next();
  };
}

module.exports = { elpisTrustCheckMiddleware };
