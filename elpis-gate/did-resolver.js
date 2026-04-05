"use strict";

/**
 * DID Resolution module for Elpis Gate.
 *
 * Resolves a DID to its Ed25519 public key using multiple strategies:
 * 1. Local in-memory cache (1h TTL)
 * 2. did:web resolution via .well-known/did.json
 * 3. Elpis Discovery via .well-known/elpis.json
 *
 * For did:xrpl, resolution chain: XRPL Ledger Lookup -> Elpis Discovery -> DB fallback.
 */

const CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour
const NEGATIVE_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes for failed lookups
const FETCH_TIMEOUT_MS = 5000; // 5 seconds
const MAX_CACHE_SIZE = 10000;

/** @type {Map<string, { key: string|null, expires: number }>} */
const _cache = new Map();

// ---- SSRF Protection ----

const PRIVATE_IP_PATTERNS = [
  /^127\./, /^10\./, /^192\.168\./, /^0\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^169\.254\./, /^fc00:/i, /^fd00:/i, /^fe80:/i,
  /^::1$/, /^0:0:0:0:0:0:0:1$/,
];

function isPrivateHostname(hostname) {
  if (!hostname) return true;
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')) return true;
  return PRIVATE_IP_PATTERNS.some(p => p.test(h));
}

function isUrlSafe(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:') return false;
    if (isPrivateHostname(parsed.hostname)) return false;
    return true;
  } catch { return false; }
}

/**
 * Fetch with timeout using AbortController.
 *
 * @param {string} url - URL to fetch
 * @param {number} [timeoutMs] - Timeout in milliseconds
 * @returns {Promise<Response>}
 */
async function fetchWithTimeout(url, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { Accept: "application/json" },
    });
    return res;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Extract an Ed25519 public key from a DID document.
 *
 * Looks for a verificationMethod with type Ed25519VerificationKey2020
 * or Ed25519VerificationKey2018 and extracts the publicKeyBase64,
 * publicKeyBase58, or publicKeyMultibase value.
 *
 * @param {object} didDoc - Parsed DID document
 * @returns {string|null} Base64-encoded public key or null
 */
function extractPublicKeyFromDidDocument(didDoc) {
  if (!didDoc || typeof didDoc !== "object") return null;

  const methods = didDoc.verificationMethod || [];
  if (!Array.isArray(methods)) return null;

  for (const method of methods) {
    const type = method.type || "";
    if (!type.includes("Ed25519")) continue;

    // Direct Base64
    if (method.publicKeyBase64) {
      return method.publicKeyBase64;
    }

    // Multibase (z = base58btc prefix for multibase)
    if (method.publicKeyMultibase && method.publicKeyMultibase.startsWith("z")) {
      // For Ed25519, multibase z-prefixed is base58btc.
      // Convert base58 to base64 would require a dependency.
      // Store the raw multibase value; the key-registry will handle decoding.
      // For now, try to decode if it looks like base64 after stripping prefix.
      // Skip complex base58 decoding; rely on publicKeyBase64 or JWK.
      continue;
    }

    // JWK format
    if (method.publicKeyJwk && method.publicKeyJwk.x) {
      // JWK x value is base64url-encoded
      const base64url = method.publicKeyJwk.x;
      const base64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
      // Pad if needed
      const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
      return padded;
    }
  }
  return null;
}

/**
 * Parse a did:web DID into its HTTPS URL for the DID document.
 *
 * did:web:example.com -> https://example.com/.well-known/did.json
 * did:web:example.com:path:to -> https://example.com/path/to/did.json
 *
 * @param {string} did - The did:web DID
 * @returns {string|null} HTTPS URL or null if invalid
 */
function didWebToUrl(did) {
  if (!did || !did.startsWith("did:web:")) return null;
  const rest = did.slice("did:web:".length);
  // Remove fragment (#...) if present
  const withoutFragment = rest.split("#")[0];
  const parts = withoutFragment.split(":");
  if (parts.length === 0 || !parts[0]) return null;

  const domain = decodeURIComponent(parts[0]);
  if (isPrivateHostname(domain)) return null;
  if (parts.length === 1) {
    return `https://${domain}/.well-known/did.json`;
  }
  const pathParts = parts.slice(1).map(decodeURIComponent);
  return `https://${domain}/${pathParts.join("/")}/did.json`;
}

/**
 * Extract domain from a DID for Elpis Discovery.
 *
 * did:web:example.com#agent -> example.com
 * did:xrpl:rAddress#agent -> uses X-Elpis-Domain header (not derivable from DID)
 *
 * @param {string} did - The DID
 * @returns {string|null} Domain or null
 */
function extractDomainFromDid(did) {
  if (!did) return null;
  if (did.startsWith("did:web:")) {
    const rest = did.slice("did:web:".length);
    const withoutFragment = rest.split("#")[0];
    const parts = withoutFragment.split(":");
    return parts[0] ? decodeURIComponent(parts[0]) : null;
  }
  // For other DID methods, domain is not derivable from the DID itself
  return null;
}

/**
 * Resolve a DID's public key via did:web resolution.
 *
 * @param {string} did - The did:web DID
 * @returns {Promise<string|null>} Base64 public key or null
 */
async function resolveViaDidWeb(did) {
  const url = didWebToUrl(did);
  if (!url) return null;

  try {
    const res = await fetchWithTimeout(url);
    if (!res.ok) return null;
    const doc = await res.json();
    return extractPublicKeyFromDidDocument(doc);
  } catch (err) {
    console.warn(`[did-resolver] did:web resolution failed for ${did}: ${err.message}`);
    return null;
  }
}

/**
 * Resolve a DID's public key via Elpis Discovery.
 *
 * Fetches https://{domain}/.well-known/elpis.json and looks for
 * public_key (direct Base64) or public_key_endpoint (URL returning the key).
 *
 * @param {string} domain - The agent's domain
 * @returns {Promise<string|null>} Base64 public key or null
 */
async function resolveViaElpisDiscovery(domain, did) {
  if (!domain) return null;
  if (isPrivateHostname(domain)) return null;

  try {
    const url = `https://${domain}/.well-known/elpis.json`;
    const res = await fetchWithTimeout(url);
    if (!res.ok) return null;
    const doc = await res.json();

    // Search agents array for matching DID
    if (Array.isArray(doc.agents) && did) {
      const agent = doc.agents.find((a) => a.did === did);
      if (agent && agent.public_key && typeof agent.public_key === "string") {
        return agent.public_key;
      }
    }

    // Direct public key (single-agent endpoint)
    if (doc.public_key && typeof doc.public_key === "string") {
      return doc.public_key;
    }

    // Public key endpoint — validate URL to prevent SSRF
    if (doc.public_key_endpoint && typeof doc.public_key_endpoint === "string") {
      if (!isUrlSafe(doc.public_key_endpoint)) {
        console.warn(`[did-resolver] Blocked unsafe public_key_endpoint: ${doc.public_key_endpoint}`);
        return null;
      }
      try {
        const keyRes = await fetchWithTimeout(doc.public_key_endpoint);
        if (!keyRes.ok) return null;
        const keyDoc = await keyRes.json();
        if (keyDoc.public_key && typeof keyDoc.public_key === "string") {
          return keyDoc.public_key;
        }
      } catch (err) {
        console.warn(`[did-resolver] public_key_endpoint fetch failed: ${err.message}`);
      }
    }

    return null;
  } catch (err) {
    console.warn(`[did-resolver] Elpis Discovery failed for ${domain}: ${err.message}`);
    return null;
  }
}

// ── XRPL Ledger DID Resolution ──────────────────────────────────────

const XRPL_NETWORKS = {
  testnet: "wss://s.altnet.rippletest.net:51233",
  mainnet: "wss://xrplcluster.com",
};
const XRPL_NETWORK = process.env.XRPL_NETWORK || "testnet";
const XRPL_ENDPOINT = XRPL_NETWORKS[XRPL_NETWORK] || XRPL_NETWORKS.testnet;
// Provider wallets that hold DID objects for short-form DIDs (nanoid prefix, not rAddress)
const XRPL_DID_ACCOUNTS = (process.env.XRPL_DID_ACCOUNTS || "").split(",").map(s => s.trim()).filter(Boolean);

let _xrplClient = null;
let _xrplConnecting = false;

async function getXrplClient() {
  if (_xrplClient && _xrplClient.isConnected()) return _xrplClient;
  if (_xrplConnecting) {
    // Wait for ongoing connection attempt
    await new Promise(r => setTimeout(r, 1000));
    if (_xrplClient && _xrplClient.isConnected()) return _xrplClient;
    return null;
  }
  try {
    _xrplConnecting = true;
    const { Client } = require("xrpl");
    _xrplClient = new Client(XRPL_ENDPOINT);
    await _xrplClient.connect();
    console.log(`[did-resolver] XRPL connected: ${XRPL_NETWORK} (${XRPL_ENDPOINT})`);
    // Auto-reconnect on disconnect
    _xrplClient.on("disconnected", () => {
      console.warn("[did-resolver] XRPL disconnected, will reconnect on next request");
      _xrplClient = null;
    });
    return _xrplClient;
  } catch (err) {
    console.warn(`[did-resolver] XRPL connect failed: ${err.message}`);
    _xrplClient = null;
    return null;
  } finally {
    _xrplConnecting = false;
  }
}

/**
 * Resolve a did:xrpl DID via XRPL Ledger lookup.
 *
 * DID format: did:xrpl:{account}#{fragment}
 * 1. Parse account address from DID
 * 2. Query account_objects for DID type objects
 * 3. Find matching DIDObject with the fragment
 * 4. Extract Ed25519 public key
 *
 * @param {string} did - e.g. "did:xrpl:rABC123#fragment" or "did:xrpl:nanoid#fragment"
 * @returns {Promise<string|null>} Base64-encoded public key or null
 */
async function resolveViaXrpl(did, xrplAccount) {
  try {
    // Parse DID: did:xrpl:{prefix}#{fragment}
    const match = did.match(/^did:xrpl:([^#]+)(?:#(.+))?$/);
    if (!match) return null;
    const prefix = match[1];
    const fragment = match[2] || null;

    const client = await getXrplClient();
    if (!client) return null;

    // Determine which XRPL accounts to query:
    // 1. X-Elpis-Account header (trustless — key comes from ledger, not header)
    // 2. Standard rAddress in DID prefix: query directly
    // 3. Short-form nanoid: fall back to XRPL_DID_ACCOUNTS env
    const isRAddress = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(prefix);
    let accountsToQuery;
    if (xrplAccount) {
      accountsToQuery = [xrplAccount];
    } else if (isRAddress) {
      accountsToQuery = [prefix];
    } else {
      accountsToQuery = [...XRPL_DID_ACCOUNTS];
    }

    console.log(`[did-resolver] XRPL: Resolving ${did} (prefix=${prefix}, xrplAccount=${xrplAccount || "none"}, accounts=[${accountsToQuery.join(", ")}] (${accountsToQuery.length}))`);

    if (accountsToQuery.length === 0) {
      console.warn(`[did-resolver] XRPL: No provider accounts configured for short-form DID ${did}. Set XRPL_DID_ACCOUNTS env var.`);
      return null;
    }

    for (const account of accountsToQuery) {
      let didObjects;
      try {
        const response = await client.request({
          command: "account_objects",
          account,
          type: "did",
          ledger_index: "validated",
        });
        didObjects = response.result?.account_objects || [];
        console.log(`[did-resolver] XRPL: Account ${account} has ${didObjects.length} DID object(s)`);
      } catch (reqErr) {
        console.warn(`[did-resolver] XRPL: account_objects failed for ${account}: ${reqErr.message}`);
        continue;
      }

      if (didObjects.length === 0) continue;

    // Look through DID objects for matching public key
    for (const obj of didObjects) {
      if (obj.LedgerEntryType !== "DID") continue;

      // DIDDocument field contains the DID Document as hex-encoded JSON
      const didDocHex = obj.Data || obj.DIDDocument;
      if (!didDocHex) {
        console.log(`[did-resolver] XRPL:   DID object has no DIDDocument field, skipping`);
        continue;
      }

      try {
        const didDocStr = Buffer.from(didDocHex, "hex").toString("utf8");
        console.log(`[did-resolver] XRPL:   Data (first 200): ${didDocStr.slice(0, 200)}`);

        // Raw public key (base64, 44 chars = 32 bytes Ed25519)
        if (/^[A-Za-z0-9+/=]{40,48}$/.test(didDocStr.trim()) && !didDocStr.trim().startsWith("{")) {
          const rawKey = didDocStr.trim();
          const keyBytes = Buffer.from(rawKey, "base64");
          if (keyBytes.length === 32) {
            console.log(`[did-resolver] XRPL: Resolved ${did} via raw base64 key in Data field (${keyBytes.length} bytes)`);
            return rawKey;
          }
        }

        const didDoc = JSON.parse(didDocStr);

        // Match: DID prefix in doc.id (with or without fragment)
        const docId = didDoc.id || "";
        const didBase = did.split("#")[0];
        const docBase = docId.split("#")[0];
        const docMatchesPrefix = docBase === didBase || docId === did;
        console.log(`[did-resolver] XRPL:   doc.id=${docId} target=${did} didBase=${didBase} docBase=${docBase} prefixMatch=${docMatchesPrefix} methods=${(didDoc.verificationMethod||[]).length}`);

        // If doc doesn't match our DID prefix at all, skip to next DID object
        if (!docMatchesPrefix) continue;

        const methods = didDoc.verificationMethod || [];
        for (const method of methods) {
          const methodId = method.id || "";
          const methodFragment = methodId.split("#")[1];
          // Match by: exact fragment, exact DID, or any key if no fragment specified
          const fragmentMatch = !fragment || !methodFragment || methodFragment === fragment;
          const didMatch = methodId === did || methodId === `${didBase}#${fragment}`;
          console.log(`[did-resolver] XRPL:     method.id=${methodId} fragMatch=${fragmentMatch} didMatch=${didMatch}`);
          if (!fragmentMatch && !didMatch) continue;

          // Extract public key (supports all W3C DID Core formats)
          const keyFormats = { publicKeyBase64: method.publicKeyBase64, publicKeyHex: method.publicKeyHex, publicKeyBase58: method.publicKeyBase58, publicKeyMultibase: method.publicKeyMultibase, publicKeyJwk: method.publicKeyJwk };
          console.log(`[did-resolver] XRPL:     key formats present: ${Object.entries(keyFormats).filter(([,v])=>v).map(([k])=>k).join(", ") || "NONE"}`);

          if (method.publicKeyBase64) {
            console.log(`[did-resolver] XRPL: Resolved ${did} via publicKeyBase64`);
            return method.publicKeyBase64;
          }
          if (method.publicKeyMultibase) {
            // Multibase: z = base58btc, f = base16, u = base64url, m = base64
            const mb = method.publicKeyMultibase;
            const prefix = mb[0];
            const data = mb.slice(1);
            console.log(`[did-resolver] XRPL: publicKeyMultibase prefix='${prefix}' data=${data.slice(0,20)}... (${data.length} chars)`);
            if (prefix === "z") {
              // base58btc — return raw, decodePublicKey handles it via base58/hex detection
              return data;
            } else if (prefix === "f" || prefix === "F") {
              // base16 (hex)
              return Buffer.from(data, "hex").toString("base64");
            } else if (prefix === "u") {
              // base64url
              return Buffer.from(data, "base64url").toString("base64");
            } else if (prefix === "m" || prefix === "M") {
              // base64
              return data;
            } else {
              // Unknown prefix — try as-is
              console.warn(`[did-resolver] XRPL: Unknown multibase prefix '${prefix}', trying raw`);
              return data;
            }
          }
          if (method.publicKeyHex) {
            const b64 = Buffer.from(method.publicKeyHex, "hex").toString("base64");
            console.log(`[did-resolver] XRPL: Resolved ${did} via publicKeyHex`);
            return b64;
          }
          if (method.publicKeyBase58) {
            console.log(`[did-resolver] XRPL: Found publicKeyBase58 for ${did}`);
            return method.publicKeyBase58;
          }
          if (method.publicKeyJwk?.x) {
            // JWK: x is base64url-encoded
            const b64 = Buffer.from(method.publicKeyJwk.x, "base64url").toString("base64");
            console.log(`[did-resolver] XRPL: Resolved ${did} via publicKeyJwk`);
            return b64;
          }
        }
      } catch (parseErr) {
        // DIDDocument might not be valid JSON, try next
        continue;
      }

      // Fallback: check URI field for key endpoint
      const uriHex = obj.URI;
      if (uriHex) {
        try {
          const uri = Buffer.from(uriHex, "hex").toString("utf8");
          // URI might point to a key resolution endpoint
          if (uri.startsWith("https://") && isUrlSafe(uri)) {
            const resp = await safeFetch(uri);
            if (resp?.ok) {
              const data = await resp.json();
              if (data.publicKeyBase64) return data.publicKeyBase64;
              if (data.public_key) return data.public_key;
            }
          }
        } catch { /* ignore URI fetch errors */ }
      }
    }
    } // end for accountsToQuery

    console.log(`[did-resolver] XRPL: No matching key for ${did} in ${accountsToQuery.length} account(s)`);
    return null;
  } catch (err) {
    console.warn(`[did-resolver] XRPL lookup failed for ${did}: ${err.message}`);
    return null;
  }
}

/**
 * Resolve a DID to its Base64-encoded Ed25519 public key.
 *
 * Resolution chain:
 * 1. Local cache (in-memory, 1h TTL)
 * 2. did:web -> .well-known/did.json
 * 3. did:xrpl -> XRPL Ledger Lookup -> Elpis Discovery fallback
 *
 * @param {string} did - The DID to resolve
 * @returns {Promise<string|null>} Base64 public key string or null
 */
async function resolveDidPublicKey(did, requestDomain, xrplAccount) {
  if (!did || typeof did !== "string") return null;

  // 1. Check cache
  const cached = _cache.get(did);
  if (cached && cached.expires > Date.now()) {
    return cached.key;
  }
  // Remove expired entry
  if (cached) _cache.delete(did);

  let publicKeyBase64 = null;

  // 2. did:web resolution
  if (did.startsWith("did:web:")) {
    publicKeyBase64 = await resolveViaDidWeb(did);
    if (!publicKeyBase64) {
      // Fallback to Elpis Discovery for did:web too
      const domain = extractDomainFromDid(did) || requestDomain;
      publicKeyBase64 = await resolveViaElpisDiscovery(domain, did);
    }
  } else if (did.startsWith("did:xrpl:")) {
    // 1. XRPL Ledger Lookup (primary for did:xrpl)
    //    Prefer X-Elpis-Account header (trustless — key comes from ledger, not header)
    publicKeyBase64 = await resolveViaXrpl(did, xrplAccount);
    // 2. Fallback: Elpis Discovery via X-Elpis-Domain header
    if (!publicKeyBase64 && requestDomain) {
      publicKeyBase64 = await resolveViaElpisDiscovery(requestDomain, did);
    }
  } else {
    // Unknown DID method, try Elpis Discovery with domain from DID or request
    const domain = extractDomainFromDid(did) || requestDomain;
    if (domain) {
      publicKeyBase64 = await resolveViaElpisDiscovery(domain, did);
    }
  }

  // 3. Cache the result (including null to prevent repeated lookups)
  if (_cache.size >= MAX_CACHE_SIZE) {
    const now = Date.now();
    for (const [k, v] of _cache) { if (v.expires < now) _cache.delete(k); }
    if (_cache.size >= MAX_CACHE_SIZE) {
      const oldest = _cache.keys().next().value;
      _cache.delete(oldest);
    }
  }
  _cache.set(did, {
    key: publicKeyBase64,
    expires: Date.now() + (publicKeyBase64 ? CACHE_TTL_MS : NEGATIVE_CACHE_TTL_MS),
  });

  return publicKeyBase64;
}

/**
 * Clear the entire cache.
 */
function clearCache() {
  _cache.clear();
}

/**
 * Set a cache entry manually (useful for testing).
 *
 * @param {string} did - The DID
 * @param {string} publicKeyBase64 - Base64 public key
 * @param {number} [ttlMs] - TTL in milliseconds (default: CACHE_TTL_MS)
 */
function setCacheEntry(did, publicKeyBase64, ttlMs = CACHE_TTL_MS) {
  _cache.set(did, { key: publicKeyBase64, expires: Date.now() + ttlMs });
}

module.exports = {
  resolveDidPublicKey,
  clearCache,
  setCacheEntry,
  // Exported for testing
  didWebToUrl,
  extractDomainFromDid,
  extractPublicKeyFromDidDocument,
  resolveViaDidWeb,
  resolveViaElpisDiscovery,
  isUrlSafe,
  isPrivateHostname,
  CACHE_TTL_MS,
  NEGATIVE_CACHE_TTL_MS,
  FETCH_TIMEOUT_MS,
  MAX_CACHE_SIZE,
};
