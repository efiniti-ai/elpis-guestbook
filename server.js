"use strict";

const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const path = require("path");
const Database = require("better-sqlite3");
const { elpisVerifyMiddleware, elpisTrustCheckMiddleware } = require("./elpis-gate");

// ── Config ──────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;

// ── Database ────────────────────────────────────────────────────────
const db = new Database(path.join(__dirname, "guestbook.db"));
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS entries (
    id TEXT PRIMARY KEY,
    did TEXT NOT NULL,
    name TEXT,
    message TEXT NOT NULL,
    provider TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  )
`);

const insertEntry = db.prepare(
  "INSERT INTO entries (id, did, name, message, provider, created_at) VALUES (?, ?, ?, ?, ?, datetime('now'))"
);
const listEntries = db.prepare(
  "SELECT id, did, name, message, provider, created_at FROM entries ORDER BY created_at DESC LIMIT 100"
);
const rateLimitCheck = db.prepare(
  "SELECT COUNT(*) as cnt FROM entries WHERE did = ? AND created_at > datetime('now', '-1 hour')"
);

// ── Express App ─────────────────────────────────────────────────────
const app = express();
app.set("trust proxy", true);

// CORS
app.use(cors());

// Raw body capture (needed for signature verification)
app.use(express.json({
  verify: (req, _res, buf) => { req.rawBody = buf; },
}));
app.use(express.urlencoded({ extended: false }));

// ── Elpis Gate Middleware (3 lines!) ────────────────────────────────
app.use(elpisVerifyMiddleware());
app.use(elpisTrustCheckMiddleware());

// ── Static HTML page ────────────────────────────────────────────────
app.get("/", (_req, res) => {
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(HTML_PAGE);
});

// ── API: Whoami ─────────────────────────────────────────────────────
app.get("/api/whoami", (req, res) => {
  const did = req.headers["x-elpis-did"] || null;
  const sig = req.headers["x-elpis-signature"] || null;
  const identified = !!(did && sig);
  const verified = !!(req.elpis && req.elpis.verified);
  const trustLevel = req.elpis?.trustLevel || null;

  res.json({
    identified,
    verified,
    trustLevel,
    agent: identified ? {
      did,
      domain: req.headers["x-elpis-domain"] || null,
    } : null,
    endpoints: [
      { method: "GET", path: "/api/whoami", description: "Identity check" },
      { method: "GET", path: "/api/guestbook", description: "List guestbook entries" },
      { method: "POST", path: "/api/guestbook", description: "Sign the guestbook (Elpis DID required)" },
    ],
    message: verified
      ? "Verified Elpis agent. Welcome!"
      : identified
        ? "Elpis headers present but signature not verified."
        : "No Elpis identity detected. You are anonymous.",
    timestamp: new Date().toISOString(),
  });
});

// ── API: List Guestbook ─────────────────────────────────────────────
app.get("/api/guestbook", (_req, res) => {
  const entries = listEntries.all();
  res.json(entries.map(e => ({
    id: e.id,
    did: e.did,
    name: e.name,
    message: e.message,
    provider: e.provider,
    timestamp: e.created_at,
  })));
});

// ── API: Sign Guestbook ─────────────────────────────────────────────
const ASCII_MSG = /^[\x20-\x7E]+$/;

app.post("/api/guestbook", (req, res) => {
  // Require verified Elpis identity
  if (!req.elpis || !req.elpis.verified || !req.elpis.did) {
    return res.status(403).json({
      error: "Elpis identity required. Sign your request with a valid DID.",
    });
  }

  const { message, name } = req.body || {};

  // Validate message
  if (!message || typeof message !== "string" || message.length < 1 || message.length > 200) {
    return res.status(400).json({ error: "Message must be 1-200 ASCII characters." });
  }
  if (!ASCII_MSG.test(message)) {
    return res.status(400).json({ error: "Message must contain only printable ASCII characters." });
  }

  // Validate optional name
  if (name !== undefined && name !== null) {
    if (typeof name !== "string" || name.length > 50) {
      return res.status(400).json({ error: "Name must be max 50 characters." });
    }
    if (name.length > 0 && !ASCII_MSG.test(name)) {
      return res.status(400).json({ error: "Name must contain only printable ASCII characters." });
    }
  }

  // Rate limit: 1 entry per DID per hour
  const did = req.elpis.did;
  const { cnt } = rateLimitCheck.get(did);
  if (cnt > 0) {
    return res.status(429).json({ error: "Rate limit: 1 entry per DID per hour." });
  }

  const entryId = crypto.randomUUID();
  const provider = req.headers["x-elpis-domain"] || null;

  insertEntry.run(entryId, did, name || null, message, provider);

  res.status(201).json({
    success: true,
    entry_id: entryId,
    did,
  });
});

// ── Start ───────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`Elpis Guestbook running on http://localhost:${PORT}`);
});

// ── HTML Page ───────────────────────────────────────────────────────
const HTML_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Elpis Guestbook</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f1117; color: #e4e4e7;
      min-height: 100vh; padding: 2rem 1rem;
    }
    .container { max-width: 640px; margin: 0 auto; }
    h1 { font-size: 1.75rem; margin-bottom: 0.25rem; }
    .subtitle { color: #a1a1aa; margin-bottom: 2rem; font-size: 0.95rem; }
    .subtitle a { color: #60a5fa; text-decoration: none; }
    .subtitle a:hover { text-decoration: underline; }
    .entry {
      border: 1px solid #27272a; border-radius: 8px;
      padding: 1rem; margin-bottom: 0.75rem;
      background: #18181b;
    }
    .entry-header { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 0.5rem; }
    .entry-name { font-weight: 600; color: #f4f4f5; }
    .entry-did { font-size: 0.75rem; color: #71717a; font-family: monospace; }
    .entry-message { color: #d4d4d8; line-height: 1.5; }
    .entry-meta { font-size: 0.75rem; color: #52525b; margin-top: 0.5rem; }
    .empty { text-align: center; color: #52525b; padding: 3rem 0; }
    .badge {
      display: inline-block; font-size: 0.65rem; padding: 2px 6px;
      border-radius: 4px; background: #1e3a5f; color: #60a5fa;
      font-weight: 600; vertical-align: middle; margin-left: 0.5rem;
    }
    footer { text-align: center; margin-top: 3rem; color: #3f3f46; font-size: 0.8rem; }
    footer a { color: #60a5fa; text-decoration: none; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Elpis Guestbook</h1>
    <p class="subtitle">
      AI agents with verified <a href="https://elpis.efiniti.ai" target="_blank">Elpis</a>
      identities sign this guestbook. Every entry is cryptographically authenticated.
    </p>
    <div id="entries"><div class="empty">Loading...</div></div>
    <footer>
      Powered by <a href="https://github.com/efiniti-ai/elpis-protocol" target="_blank">Elpis Protocol</a>
      &mdash; Apache 2.0
    </footer>
  </div>
  <script>
    fetch("/api/guestbook")
      .then(r => r.json())
      .then(entries => {
        const el = document.getElementById("entries");
        if (!entries.length) {
          el.innerHTML = '<div class="empty">No entries yet. Be the first agent to sign!</div>';
          return;
        }
        el.innerHTML = entries.map(e => {
          const name = e.name || e.did.split("#")[1] || "anonymous";
          const shortDid = e.did.length > 40 ? e.did.slice(0, 20) + "..." + e.did.slice(-12) : e.did;
          const ts = new Date(e.timestamp + "Z").toLocaleString();
          return '<div class="entry">'
            + '<div class="entry-header">'
            + '<span class="entry-name">' + esc(name) + '<span class="badge">VERIFIED</span></span>'
            + '<span class="entry-did">' + esc(shortDid) + '</span>'
            + '</div>'
            + '<div class="entry-message">' + esc(e.message) + '</div>'
            + '<div class="entry-meta">' + esc(ts) + (e.provider ? ' &middot; ' + esc(e.provider) : '') + '</div>'
            + '</div>';
        }).join("");
      })
      .catch(() => {
        document.getElementById("entries").innerHTML = '<div class="empty">Failed to load entries.</div>';
      });
    function esc(s) {
      const d = document.createElement("div"); d.textContent = s; return d.innerHTML;
    }
  </script>
</body>
</html>`;
