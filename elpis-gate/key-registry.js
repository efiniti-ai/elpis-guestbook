"use strict";

const fs = require("fs");
const path = require("path");
const { resolveDidPublicKey } = require("./did-resolver");

/**
 * Local public key registry for Elpis DID resolution.
 *
 * Resolution chain (in order):
 * 1. Static registry: keys.json file or ELPIS_KEY_REGISTRY env var
 * 2. Database: agents table public_key column
 * 3. DID Resolution: did:web / Elpis Discovery (via did-resolver.js)
 *
 * keys.json remains the highest-priority fallback for bootstrapping.
 */

const DEFAULT_REGISTRY_PATH = path.join(__dirname, "keys.json");

let _registry = null;
let _dbRef = null;

/**
 * Set a reference to the analytics DB module for runtime key lookups.
 *
 * @param {object} db - The analytics/db module (must expose getAgentByDid)
 */
function setDbRef(db) {
  _dbRef = db;
}

/**
 * Load the key registry from file or environment.
 *
 * Resolution order:
 * 1. ELPIS_KEY_REGISTRY env var (JSON string)
 * 2. ELPIS_KEY_REGISTRY_PATH env var (path to JSON file)
 * 3. Default keys.json in elpis-gate/ directory
 *
 * @returns {object} Map of DID -> Base64 public key
 */
function loadRegistry() {
  if (_registry) return _registry;

  // 1. Inline JSON from env
  const envJson = process.env.ELPIS_KEY_REGISTRY;
  if (envJson) {
    try {
      _registry = JSON.parse(envJson);
      return _registry;
    } catch {
      console.error("[key-registry] Failed to parse ELPIS_KEY_REGISTRY env");
    }
  }

  // 2. File path from env
  const envPath = process.env.ELPIS_KEY_REGISTRY_PATH;
  const filePath = envPath || DEFAULT_REGISTRY_PATH;

  if (fs.existsSync(filePath)) {
    try {
      _registry = JSON.parse(fs.readFileSync(filePath, "utf8"));
      console.log(
        `[key-registry] Loaded ${Object.keys(_registry).length} key(s) from ${filePath}`,
      );
      return _registry;
    } catch (err) {
      console.error(`[key-registry] Failed to read ${filePath}: ${err.message}`);
    }
  }

  // 3. Empty registry (no keys configured)
  console.warn("[key-registry] No key registry found — all DIDs will be rejected");
  _registry = {};
  return _registry;
}

/**
 * Decode a Base64 public key string to a 32-byte Uint8Array.
 *
 * @param {string} keyBase64 - Base64-encoded public key
 * @param {string} did - DID for error logging
 * @returns {Uint8Array|null} 32-byte public key or null
 */
function decodePublicKey(keyBase64, did) {
  if (!keyBase64) return null;
  try {
    // Auto-detect hex-encoded keys (64 hex chars = 32 bytes)
    const isHex = /^[0-9a-f]{64}$/i.test(keyBase64);
    const keyBytes = isHex
      ? Buffer.from(keyBase64, "hex")
      : Buffer.from(keyBase64, "base64");
    if (keyBytes.length !== 32) {
      console.error(
        `[key-registry] Invalid key length for ${did}: expected 32, got ${keyBytes.length}`,
      );
      return null;
    }
    return new Uint8Array(keyBytes);
  } catch {
    console.error(`[key-registry] Failed to decode key for ${did}`);
    return null;
  }
}

/**
 * Resolve a DID to its Ed25519 public key.
 *
 * Resolution chain:
 * 1. Static registry (keys.json / env var) — fastest, highest priority
 * 2. Database agents table (public_key column)
 * 3. DID Resolution (did:web / Elpis Discovery) — network calls
 *
 * @param {string} did - The DID to resolve (e.g. "did:xrpl:rAddress#agent_id")
 * @returns {Promise<Uint8Array|null>} 32-byte public key or null if unknown
 */
async function resolvePublicKey(did, requestDomain, xrplAccount) {
  // 1. Static registry (keys.json / env var) — highest priority, emergency override
  const registry = loadRegistry();
  const staticKey = registry[did];
  if (staticKey) {
    return decodePublicKey(staticKey, did);
  }

  // 2. Network DID Resolution (freshest key, survives rotation)
  if (requestDomain) {
    try {
      const resolvedKey = await resolveDidPublicKey(did, requestDomain, xrplAccount);
      if (resolvedKey) {
        // Update DB cache with fresh key
        if (_dbRef && typeof _dbRef.updateAgentPublicKey === "function") {
          try { _dbRef.updateAgentPublicKey(did, resolvedKey); } catch {}
        }
        return decodePublicKey(resolvedKey, did);
      }
    } catch (err) {
      console.warn(`[key-registry] Network resolution failed for ${did}: ${err.message}`);
    }
  }

  // 3. Database fallback (cached key, used when network unavailable)
  if (_dbRef && typeof _dbRef.getAgentByDid === "function") {
    try {
      const agent = _dbRef.getAgentByDid(did);
      if (agent && agent.public_key) {
        return decodePublicKey(agent.public_key, did);
      }
    } catch (err) {
      console.warn(`[key-registry] DB lookup failed for ${did}: ${err.message}`);
    }
  }

  return null;
}

/**
 * Reset the cached registry (useful for testing).
 */
function resetRegistry() {
  _registry = null;
}

/**
 * Set a custom registry object (useful for testing).
 *
 * @param {object} registry - Map of DID -> Base64 public key
 */
function setRegistry(registry) {
  _registry = registry;
}

module.exports = {
  loadRegistry,
  resolvePublicKey,
  resetRegistry,
  setRegistry,
  setDbRef,
};
