"use strict";

const express = require("express");
const { body, validationResult } = require("express-validator");
const sanitizeHtml = require("sanitize-html");
const fs = require("fs");
const path = require("path");
const { v4: uuidv4 } = require("uuid");

const { encrypt } = require("../utils/crypto");
const { sendContactNotification } = require("../utils/mailer");
const logger = require("../utils/logger");

const router = express.Router();

// Submissions are written here, encrypted, purely as a local audit trail.
// This directory is NOT served statically by this app and should sit
// outside any web root at deploy time — see backend/README.md.
const DATA_DIR = path.join(__dirname, "..", "data");
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

function clean(input) {
  // Strip all HTML/script content; the site never renders this text
  // back as markup, but sanitizing at the boundary is cheap insurance
  // (defense in depth against A03: Injection).
  return sanitizeHtml(String(input || ""), { allowedTags: [], allowedAttributes: {} }).trim();
}

const validators = [
  body("name").isString().trim().isLength({ min: 2, max: 120 }).withMessage("Name must be 2–120 characters."),
  body("email").isString().trim().isEmail().isLength({ max: 180 }).withMessage("A valid email address is required."),
  body("organization").optional({ checkFalsy: true }).isString().trim().isLength({ max: 160 }),
  body("message").isString().trim().isLength({ min: 10, max: 4000 }).withMessage("Message must be 10–4000 characters."),
  body("rating").optional({ checkFalsy: true }).isInt({ min: 1, max: 5 }).withMessage("Rating must be between 1 and 5."),
  // Honeypot: must always arrive empty from a real browser.
  body("website").optional().isString()
];

router.post("/", validators, async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ message: errors.array()[0].msg });
  }

  // Honeypot check: a filled hidden field means an automated submission.
  // We respond exactly as we would to a real, successful submission, so
  // the bot (or its operator) learns nothing about how it was detected.
  if (req.body.website) {
    logger.info("Honeypot triggered; submission discarded silently.");
    return res.status(200).json({ message: "Message received. We'll be in touch." });
  }

  const submission = {
    id: uuidv4(),
    receivedAt: new Date().toISOString(),
    name: clean(req.body.name),
    email: clean(req.body.email),
    organization: clean(req.body.organization),
    message: clean(req.body.message),
    rating: req.body.rating || null
  };

  // 1) Persist an encrypted local copy (AES-256-GCM). Filename is a
  //    fresh random UUID, never derived from user input, so there is
  //    no path-traversal surface here.
  try {
    const encrypted = encrypt(JSON.stringify(submission));
    fs.writeFileSync(path.join(DATA_DIR, `${submission.id}.enc`), encrypted, { mode: 0o600 });
  } catch (err) {
    logger.error("Failed to persist encrypted submission.", { id: submission.id, reason: err.message });
    return res.status(500).json({ message: "Something went wrong on our end. Please try again shortly." });
  }

  // 2) Notify the internal team by email over TLS. The recipient address
  //    lives only in the server's environment (see utils/mailer.js) and
  //    is never present in this response or in any log line.
  const result = await sendContactNotification({
    name: submission.name,
    email: submission.email,
    organization: submission.organization,
    message: submission.message,
    rating: submission.rating,
    submissionId: submission.id
  });

  if (!result.sent) {
    // The encrypted copy is already safely on disk, so nothing is lost —
    // we still tell the visitor it succeeded (their data is safe) and
    // let the ops team pick it up from the encrypted store.
    logger.error("Submission stored but notification email failed.", { id: submission.id });
  }

  logger.info("Submission processed.", { id: submission.id });
  return res.status(200).json({ message: "Message received securely. We'll be in touch." });
});

module.exports = router;
