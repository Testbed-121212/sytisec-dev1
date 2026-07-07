"use strict";

const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");

/**
 * Helmet: sets a strict set of security headers. This backend serves
 * JSON only (no HTML), so the CSP here is intentionally locked all the
 * way down — the browser should never render this origin's response
 * as a document.
 */
const helmetMiddleware = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'none'"],
      frameAncestors: ["'none'"],
      baseUri: ["'none'"]
    }
  },
  crossOriginResourcePolicy: { policy: "same-site" },
  crossOriginOpenerPolicy: { policy: "same-origin" },
  crossOriginEmbedderPolicy: false, // this backend serves JSON only, no embedded resources to police
  referrerPolicy: { policy: "no-referrer" },
  hsts: { maxAge: 63072000, includeSubDomains: true, preload: true },
  noSniff: true,
  frameguard: { action: "deny" },
  hidePoweredBy: true,
  permittedCrossDomainPolicies: { permittedPolicies: "none" }
});

/**
 * X-Robots-Tag on every response from this API. The frontend already
 * carries the authoritative anti-indexing header (see README §3 and
 * §7) but this backend can be probed directly by URL, so it gets the
 * same treatment: nothing this service returns should ever be indexed,
 * cached, or snippet-previewed.
 */
function robotsHeaderMiddleware(req, res, next) {
  res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet");
  next();
}

/**
 * CORS: only the exact configured frontend origin may call this API,
 * with credentials (for the CSRF cookie) enabled only for that origin.
 * Requests from any other origin are rejected by the browser itself.
 */
const allowedOrigin = process.env.FRONTEND_ORIGIN;
const corsMiddleware = cors({
  origin: function (origin, callback) {
    // Allow same-origin/non-browser tools (no Origin header) and the
    // single configured frontend origin. Reject everything else.
    if (!origin || origin === allowedOrigin) {
      callback(null, true);
    } else {
      callback(new Error("Origin not allowed by CORS policy"));
    }
  },
  credentials: true,
  methods: ["GET", "POST"],
  allowedHeaders: ["Content-Type", "X-CSRF-Token"]
});

/**
 * General API rate limit — blunts basic scraping/abuse across all routes.
 */
const generalLimiter = rateLimit({
  windowMs: Number(process.env.RATE_LIMIT_WINDOW_MINUTES || 15) * 60 * 1000,
  max: Number(process.env.RATE_LIMIT_MAX_REQUESTS || 100),
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many requests. Please try again later." }
});

/**
 * Tighter limit specifically on the contact/feedback endpoint, since
 * that's the one path that triggers outbound email and disk writes.
 */
const contactLimiter = rateLimit({
  windowMs: Number(process.env.RATE_LIMIT_WINDOW_MINUTES || 15) * 60 * 1000,
  max: Number(process.env.CONTACT_RATE_LIMIT_MAX || 5),
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many submissions from this network. Please try again later." }
});

module.exports = { helmetMiddleware, corsMiddleware, generalLimiter, contactLimiter, robotsHeaderMiddleware };
