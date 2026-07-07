"use strict";

require("dotenv").config();

const express = require("express");
const cookieParser = require("cookie-parser");
const logger = require("./utils/logger");
const { helmetMiddleware, corsMiddleware, generalLimiter, contactLimiter, robotsHeaderMiddleware } = require("./middleware/security");
const { antiDorkMiddleware, canaryHandler } = require("./middleware/antidork");
const csrf = require("./middleware/csrf");
const contactRouter = require("./routes/contact");

// Fail fast if required secrets are missing — better to refuse to start
// than to run in a half-configured, insecure state.
const REQUIRED_ENV = ["FRONTEND_ORIGIN", "CONTACT_EMAIL", "ENCRYPTION_KEY", "SMTP_HOST", "SMTP_USER", "SMTP_PASS"];
const missing = REQUIRED_ENV.filter((key) => !process.env[key]);
if (missing.length) {
  // eslint-disable-next-line no-console
  console.error(`Refusing to start: missing required environment variables: ${missing.join(", ")}`);
  process.exit(1);
}

const app = express();

// This backend is designed to sit behind a TLS-terminating reverse proxy
// (Nginx, Caddy, or your hosting provider's load balancer). 'trust proxy'
// lets rate limiting and secure cookies work correctly behind it.
app.set("trust proxy", 1);

app.use(helmetMiddleware);
app.use(robotsHeaderMiddleware);
app.use(corsMiddleware);
app.use(cookieParser());
app.use(express.json({ limit: "16kb" })); // small, deliberate body limit
app.use(generalLimiter);

// Screens every request for dork-target paths, known scanner user
// agents, and IPs already soft-blocked for repeated recon attempts.
// Mounted ahead of the route table so it also covers requests that
// would otherwise just fall through to the generic 404. See
// middleware/antidork.js for the full anti-dorking design notes.
app.use(antiDorkMiddleware);

// Never reveal framework/version details.
app.disable("x-powered-by");

app.get("/api/csrf-token", (req, res) => {
  const token = csrf.issueToken(req, res);
  res.status(200).json({ csrfToken: token });
});

app.use("/api/contact", contactLimiter, csrf.verifyToken, contactRouter);

// Honeytoken route. This path is never linked anywhere a human or a
// well-behaved crawler would follow it — the only reference to it is
// a hidden, aria-hidden, tabindex="-1" trap link in the frontend
// (see index.html, .trap-link). A hit here can only come from an
// automated tool crawling every href it can find, so it immediately
// escalates that IP to a soft block.
app.get("/api/__canary", canaryHandler);

app.get("/healthz", (req, res) => res.status(200).json({ status: "ok" }));

// Generic 404 — no stack traces, no path echoing.
app.use((req, res) => {
  res.status(404).json({ message: "Not found." });
});

// Generic error handler — never leak stack traces or internals to clients.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  logger.error("Unhandled error.", { reason: err.message });
  res.status(500).json({ message: "Something went wrong. Please try again shortly." });
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  logger.info(`Sytisec backend listening on port ${PORT} (${process.env.NODE_ENV || "development"}).`);
});
