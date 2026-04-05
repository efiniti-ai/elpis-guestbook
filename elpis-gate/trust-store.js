"use strict";

const fs = require("fs");
const path = require("path");

/**
 * JSON-based trust level store for Elpis agents.
 *
 * Maps DIDs to trust levels: "unknown", "trusted", "suspicious", "blocked".
 * Pattern follows key-registry.js: load from env var or JSON file.
 *
 * Store format (JSON):
 * {
 *   "did:web:example.com#agent": "trusted",
 *   "did:xrpl:rAddress#bot": "blocked"
 * }
 */

const VALID_TRUST_LEVELS = ["unknown", "trusted", "suspicious", "blocked"];
const DEFAULT_TRUST_LEVEL = "unknown";
const BUNDLED_STORE_PATH = path.join(__dirname, "trust-store.json");
const DATA_STORE_PATH = path.join(__dirname, "..", "data", "trust-store.json");

let _store = null;

/**
 * Load the trust store from file or environment.
 *
 * Resolution order:
 * 1. ELPIS_TRUST_STORE env var (JSON string)
 * 2. ELPIS_TRUST_STORE_PATH env var (path to JSON file)
 * 3. Default trust-store.json in elpis-gate/ directory
 * 4. Empty store (all DIDs default to "unknown")
 *
 * Invalid entries (non-string values or unrecognised trust levels) are
 * silently dropped and logged.
 *
 * @returns {object} Map of DID -> trust level string
 */
function loadStore() {
  if (_store) return _store;

  let raw = null;

  // 1. Inline JSON from env
  const envJson = process.env.ELPIS_TRUST_STORE;
  if (envJson) {
    try {
      raw = JSON.parse(envJson);
    } catch {
      console.error("[trust-store] Failed to parse ELPIS_TRUST_STORE env");
    }
  }

  // 2. File path from env, volume, or bundled default
  if (!raw) {
    const envPath = process.env.ELPIS_TRUST_STORE_PATH;
    // Priority: env path > volume path > bundled default
    const candidates = envPath
      ? [envPath]
      : [DATA_STORE_PATH, BUNDLED_STORE_PATH];

    for (const filePath of candidates) {
      if (fs.existsSync(filePath)) {
        try {
          raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
          console.log(`[trust-store] Loaded from ${filePath}`);
          break;
        } catch (err) {
          console.error(`[trust-store] Failed to read ${filePath}: ${err.message}`);
        }
      }
    }
  }

  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    console.warn("[trust-store] No trust store found — all DIDs default to 'unknown'");
    _store = {};
    return _store;
  }

  // Validate entries
  _store = {};
  for (const [did, level] of Object.entries(raw)) {
    if (typeof level !== "string" || !VALID_TRUST_LEVELS.includes(level)) {
      console.warn(
        `[trust-store] Invalid trust level "${level}" for DID "${did}" — skipping`,
      );
      continue;
    }
    _store[did] = level;
  }

  console.log(
    `[trust-store] ${Object.keys(_store).length} DID(s) registered`,
  );
  return _store;
}

/**
 * Look up the trust level for a DID.
 *
 * @param {string} did - The agent DID to look up
 * @returns {string} One of "unknown", "trusted", "suspicious", "blocked"
 */
function getTrustLevel(did) {
  const store = loadStore();
  return store[did] || DEFAULT_TRUST_LEVEL;
}

/**
 * Reset the cached store (useful for testing).
 */
function resetStore() {
  _store = null;
}

/**
 * Set a custom store object (useful for testing).
 *
 * @param {object} store - Map of DID -> trust level
 */
function setStore(store) {
  _store = store;
}

module.exports = {
  loadStore,
  getTrustLevel,
  resetStore,
  setStore,
  VALID_TRUST_LEVELS,
  DEFAULT_TRUST_LEVEL,
};
