"use strict";

const logger = require("../utils/logger");

/**
 * ANTI-DORKING / RECON-DETECTION MIDDLEWARE
 * ------------------------------------------------------------------
 * This is a defense-in-depth layer, not a replacement for:
 *   - X-Robots-Tag + robots.txt + <meta robots> (keeps the site out
 *     of search indexes in the first place — see README §3)
 *   - proxy/server-level rules that deny dotfiles, backups and
 *     directory listing (see deploy/nginx.conf.example and
 *     deploy/.htaccess.example)
 *
 * What it adds on top of those:
 *   1. Blocks requests for the exact file/path patterns that dork
 *      queries and automated scanners probe for first
 *      (filetype:env, filetype:sql, intitle:index.of, wp-*, .git, …).
 *   2. Blocks requests carrying known scanner/recon tool user agents.
 *   3. Serves a hidden "canary" link from the frontend (see
 *      index.html, the .trap-link element) that no legitimate visitor
 *      or well-behaved crawler would ever request. Any hit is treated
 *      as confirmed automated reconnaissance.
 *   4. Keeps an in-memory strike counter per IP. Once an IP crosses
 *      the threshold it is soft-blocked for a cool-down window.
 *      This is intentionally in-process and lightweight — at real
 *      production scale, promote this to the edge (Cloudflare/WAF,
 *      fail2ban reading sytisec-backend.log, etc.) rather than
 *      relying on a single Node process to hold the full block list.
 *
 * Every rejection returns the same generic 404 the app already uses
 * for unknown routes — never a distinct 403 — so a scanner can't use
 * the response code itself to fingerprint that it tripped a trap.
 */

// Path fragments that dork operators and scanners target most often.
// Matched case-insensitively against the request path only (never the
// query string, so this can't be used to fingerprint legitimate query
// params).
const DORK_PATH_PATTERNS = [
  /\.env(\..*)?$/i,
  /\.git(\/|$)/i,
  /\.svn(\/|$)/i,
  /\.htpasswd$/i,
  /\.htaccess$/i,
  /wp-(login|admin|config|content)/i,
  /xmlrpc\.php$/i,
  /phpmyadmin/i,
  /\bconfig\.(php|json|yml|yaml)$/i,
  /\bdb(_backup)?\.sql$/i,
  /\bbackup(\.zip|\.tar|\.sql|\.bak)?$/i,
  /\bdump\.sql$/i,
  /id_rsa(\.pub)?$/i,
  /\.aws\/credentials$/i,
  /\.ssh\//i,
  /docker-compose\.ya?ml$/i,
  /\.DS_Store$/i,
  /composer\.(json|lock)$/i,
  /\.well-known\/traffic-advice$/i,
  /server-status$/i,
  /\.bak$|\.old$|\.orig$|\.swp$/i
];

// Known automated-scanning / dorking-adjacent tool signatures. This is
// intentionally narrow (well-known offensive tools and generic HTTP
// libraries used almost exclusively by unattended scripts) rather than
// broad, so it never blocks a real browser or a well-behaved crawler.
const BLOCKED_UA_PATTERNS = [
  /sqlmap/i,
  /nikto/i,
  /nuclei/i,
  /masscan/i,
  /zgrab/i,
  /gobuster/i,
  /dirbuster/i,
  /wpscan/i,
  /acunetix/i,
  /nessus/i,
  /nmap scripting engine/i,
  /shodan/i,
  /censys/i,
  /dork/i
];

// Deliberately NOT included: curl, python-requests, go-http-client, Scrapy,
// or any other generic HTTP-library user agent. Those are used by
// legitimate uptime monitors, CI jobs, and internal health checks
// (including this app's own /healthz probe target) far more often than
// by attackers, so blocking on the library name alone would trade a
// small security benefit for real operational instability. Anti-dork
// coverage against generic clients instead comes from the path-pattern
// list above and the strike/soft-block mechanism, not from UA sniffing.

const STRIKE_LIMIT = Number(process.env.ANTIDORK_STRIKE_LIMIT || 3);
const STRIKE_WINDOW_MS = Number(process.env.ANTIDORK_STRIKE_WINDOW_MINUTES || 30) * 60 * 1000;
const BLOCK_DURATION_MS = Number(process.env.ANTIDORK_BLOCK_MINUTES || 60) * 60 * 1000;

// In-memory strike ledger: ip -> { count, firstStrikeAt, blockedUntil }
const ledger = new Map();

function getClientIp(req) {
  return req.ip || (req.connection && req.connection.remoteAddress) || "unknown";
}

function recordStrike(ip, reason, req) {
  const now = Date.now();
  const entry = ledger.get(ip) || { count: 0, firstStrikeAt: now, blockedUntil: 0 };

  if (now - entry.firstStrikeAt > STRIKE_WINDOW_MS) {
    entry.count = 0;
    entry.firstStrikeAt = now;
  }

  entry.count += 1;

  if (entry.count >= STRIKE_LIMIT) {
    entry.blockedUntil = now + BLOCK_DURATION_MS;
    logger.warn("Anti-dork: IP soft-blocked after repeated recon attempts.", {
      ip,
      strikes: entry.count,
      reason,
      path: req.path
    });
  } else {
    logger.warn("Anti-dork: recon attempt recorded.", { ip, strikes: entry.count, reason, path: req.path });
  }

  ledger.set(ip, entry);
}

function isBlocked(ip) {
  const entry = ledger.get(ip);
  return !!entry && entry.blockedUntil > Date.now();
}

// Periodic cleanup so the ledger doesn't grow unbounded on a long-running process.
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of ledger.entries()) {
    if (entry.blockedUntil < now && now - entry.firstStrikeAt > STRIKE_WINDOW_MS) {
      ledger.delete(ip);
    }
  }
}, 15 * 60 * 1000).unref();

/**
 * Main middleware — mount this before the route table so every request
 * is screened, including ones that would otherwise fall through to the
 * generic 404 handler.
 */
function antiDorkMiddleware(req, res, next) {
  const ip = getClientIp(req);

  if (isBlocked(ip)) {
    return res.status(404).json({ message: "Not found." });
  }

  const path = req.path || "";
  const ua = req.get("user-agent") || "";

  const pathHit = DORK_PATH_PATTERNS.some((pattern) => pattern.test(path));
  if (pathHit) {
    recordStrike(ip, "dork-target-path", req);
    return res.status(404).json({ message: "Not found." });
  }

  const uaHit = BLOCKED_UA_PATTERNS.some((pattern) => pattern.test(ua));
  if (uaHit) {
    recordStrike(ip, "blocked-user-agent", req);
    return res.status(404).json({ message: "Not found." });
  }

  next();
}

/**
 * Honeytoken / canary route handler. Wire this to a path that only
 * appears as a hidden (aria-hidden, off-screen, tabindex="-1") link in
 * the frontend markup — see the `.trap-link` element in index.html.
 * No real user can click it and no compliant crawler follows
 * `rel="nofollow"` links it can't even see; a hit here is treated as
 * a confirmed automated probe and immediately escalates that IP's
 * strike count to the block threshold.
 */
function canaryHandler(req, res) {
  const ip = getClientIp(req);
  const entry = ledger.get(ip) || { count: 0, firstStrikeAt: Date.now(), blockedUntil: 0 };
  entry.count = STRIKE_LIMIT;
  entry.blockedUntil = Date.now() + BLOCK_DURATION_MS;
  ledger.set(ip, entry);
  logger.warn("Anti-dork: canary route triggered — IP blocked immediately.", { ip, path: req.path });
  res.status(404).json({ message: "Not found." });
}

module.exports = { antiDorkMiddleware, canaryHandler };
