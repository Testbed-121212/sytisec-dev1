"use strict";

const winston = require("winston");

const REDACT_KEYS = ["password", "pass", "smtp_pass", "authtag", "token", "csrftoken", "email", "contact_email"];

function redact(meta) {
  if (!meta || typeof meta !== "object") return meta;
  const clone = Array.isArray(meta) ? [] : {};
  for (const [key, value] of Object.entries(meta)) {
    if (REDACT_KEYS.includes(key.toLowerCase())) {
      clone[key] = "[redacted]";
    } else if (value && typeof value === "object") {
      clone[key] = redact(value);
    } else {
      clone[key] = value;
    }
  }
  return clone;
}

const logger = winston.createLogger({
  level: process.env.NODE_ENV === "production" ? "info" : "debug",
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.printf(({ timestamp, level, message, ...meta }) => {
      const safeMeta = redact(meta);
      const metaStr = Object.keys(safeMeta).length ? " " + JSON.stringify(safeMeta) : "";
      return `[${timestamp}] ${level.toUpperCase()}: ${message}${metaStr}`;
    })
  ),
  transports: [
    new winston.transports.Console(),
    new winston.transports.File({ filename: "sytisec-backend.log" })
  ]
});

module.exports = logger;
