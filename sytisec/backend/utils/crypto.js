"use strict";

const crypto = require("crypto");

const ALGO = "aes-256-gcm";

/**
 * Loads and validates the 32-byte encryption key from the environment.
 * Fails fast and loudly at startup rather than silently writing
 * unencrypted data if the key is missing or malformed.
 */
function loadKey() {
  const hex = process.env.ENCRYPTION_KEY;
  if (!hex || hex.length !== 64) {
    throw new Error(
      "ENCRYPTION_KEY must be set to a 64-character hex string (32 bytes). " +
      "Generate one with: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\""
    );
  }
  return Buffer.from(hex, "hex");
}

const KEY = loadKey();

/**
 * Encrypts a UTF-8 string. Returns a single hex-encoded blob containing
 * iv + authTag + ciphertext, so the caller only has to store one string.
 */
function encrypt(plainText) {
  const iv = crypto.randomBytes(12); // 96-bit IV, recommended for GCM
  const cipher = crypto.createCipheriv(ALGO, KEY, iv);
  const ciphertext = Buffer.concat([cipher.update(plainText, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([iv, authTag, ciphertext]).toString("hex");
}

/**
 * Reverses encrypt(). Throws if the auth tag does not verify — i.e. the
 * ciphertext was tampered with or the wrong key is in use.
 */
function decrypt(blobHex) {
  const blob = Buffer.from(blobHex, "hex");
  const iv = blob.subarray(0, 12);
  const authTag = blob.subarray(12, 28);
  const ciphertext = blob.subarray(28);
  const decipher = crypto.createDecipheriv(ALGO, KEY, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

module.exports = { encrypt, decrypt };
