"use strict";

const crypto = require("crypto");

const COOKIE_NAME = "sytisec_csrf";

function issueToken(req, res) {
  const token = crypto.randomBytes(32).toString("hex");
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,     // JS on the page can never read the cookie value directly
    secure: true,        // sent only over HTTPS
    sameSite: "strict",  // never sent on cross-site navigations
    maxAge: 60 * 60 * 1000
  });
  return token;
}

/**
 * Verifies that the token the client echoed back (via header or body)
 * matches the value the server itself set as an httpOnly cookie. A
 * page controlled by an attacker on another origin cannot read the
 * cookie (httpOnly) and, thanks to sameSite=strict, cannot even cause
 * the browser to send it — so it cannot reproduce a matching value.
 */
function verifyToken(req, res, next) {
  const cookieToken = req.cookies ? req.cookies[COOKIE_NAME] : null;
  const suppliedToken = req.get("X-CSRF-Token") || (req.body && req.body.csrfToken);

  if (!cookieToken || !suppliedToken || cookieToken !== suppliedToken) {
    return res.status(403).json({ message: "Request could not be verified. Please refresh the page and try again." });
  }
  next();
}

module.exports = { issueToken, verifyToken, COOKIE_NAME };
