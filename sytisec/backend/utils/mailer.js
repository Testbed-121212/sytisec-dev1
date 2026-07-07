"use strict";

const nodemailer = require("nodemailer");
const logger = require("./logger");

let transporter = null;

function getTransporter() {
  if (transporter) return transporter;
  transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 465),
    secure: String(process.env.SMTP_SECURE || "true") === "true", // TLS
    auth: {
      user: process.env.SMTP_USER,
      pass: process.env.SMTP_PASS
    }
  });
  return transporter;
}

/**
 * Sends the submission to the internal recipient configured in the
 * environment. The recipient address is read from process.env only,
 * at send time, and is never returned to the caller, never logged,
 * and never included in any thrown error message.
 */
async function sendContactNotification({ name, email, organization, message, rating, submissionId }) {
  const recipient = process.env.CONTACT_EMAIL;
  if (!recipient) {
    logger.error("CONTACT_EMAIL is not configured — notification not sent.");
    return { sent: false };
  }

  const body = [
    `New secure submission received (ref: ${submissionId}).`,
    "",
    `Name: ${name}`,
    `Email: ${email}`,
    organization ? `Organization: ${organization}` : null,
    rating ? `Feedback rating: ${rating}/5` : null,
    "",
    "Message:",
    message
  ].filter(Boolean).join("\n");

  try {
    await getTransporter().sendMail({
      from: `"Sytisec Website" <${process.env.SMTP_USER}>`,
      to: recipient,
      replyTo: email,
      subject: `Sytisec — new website submission (${submissionId})`,
      text: body
    });
    return { sent: true };
  } catch (err) {
    // Log the failure without leaking the recipient address or SMTP creds.
    logger.error("Notification email failed to send.", { submissionId, reason: err.message });
    return { sent: false };
  }
}

module.exports = { sendContactNotification };
