"use strict";

/**
 * Check whether the request explicitly asks for Elpis JSON content.
 *
 * We parse the Accept header manually instead of relying on Express's
 * `req.accepts()` because the latter treats `*∕*` as a match for any
 * type.  For Elpis content-negotiation we require the client to
 * **explicitly** list `application/elpis+json` — wildcard entries and
 * browser-default headers must NOT qualify.
 *
 * @param {import("express").Request} req - Express request object
 * @returns {boolean} `true` only when the Accept header explicitly
 *   contains `application/elpis+json`
 */
function isElpisAccept(req) {
  const accept = req.headers.accept || "";
  const types = accept
    .split(",")
    .map((t) => t.split(";")[0].trim().toLowerCase());
  return types.includes("application/elpis+json");
}

module.exports = { isElpisAccept };
