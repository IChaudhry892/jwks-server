/**
 * @module encryption
 * @description AES-256-GCM encryption for the RSA private keys stored in the database.
 * The encryption key comes from the NOT_MY_KEY environment variable, which is never
 * written in the code or committed. Each encryption uses a fresh random IV, and GCM's
 * auth tag makes decryption fail if the data was tampered with or the wrong key is used.
 *
 * Encrypted blob layout (stored in the keys table's key BLOB column):
 *   bytes 0-11  - IV (12 bytes, random per encryption, not secret)
 *   bytes 12-27 - GCM auth tag (16 bytes)
 *   bytes 28+   - ciphertext (same length as the plaintext)
 */

const crypto = require('crypto');

/** @type {string} Symmetric cipher used for private keys. */
const ALGORITHM = 'aes-256-gcm';
/** @type {number} IV length in bytes (the standard size for AES-GCM). */
const IV_LENGTH = 12;
/** @type {number} GCM auth tag length in bytes. */
const TAG_LENGTH = 16;

/**
 * Derives the 32-byte AES-256 key from the NOT_MY_KEY environment variable.
 * NOT_MY_KEY can be any length; hashing it with SHA-256 always produces exactly
 * 32 bytes. The key is read on every call and never logged or exported.
 *
 * @returns {Buffer} The 32-byte encryption key.
 * @throws {Error} If NOT_MY_KEY is not set or is empty.
 */
function getEncryptionKey() {
  const secretKey = process.env.NOT_MY_KEY;
  if (!secretKey) {
    throw new Error('NOT_MY_KEY environment variable is not set.');
  }
  return crypto.createHash('sha256').update(secretKey).digest();
}

/**
 * Encrypts a string with AES-256-GCM using a new random IV.
 * Encrypting the same plaintext twice gives different output.
 *
 * @param {string} plaintext - The text to encrypt, e.g. a PKCS#1 PEM private key.
 * @returns {Buffer} The IV, auth tag, and ciphertext packed into one Buffer.
 * @throws {Error} If NOT_MY_KEY is not set.
 */
function encrypt(plaintext) {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]);
}

/**
 * Decrypts a Buffer produced by encrypt() back into the original string.
 *
 * @param {Buffer} blob - The IV, auth tag, and ciphertext packed by encrypt().
 * @returns {string} The original plaintext.
 * @throws {Error} If NOT_MY_KEY is not set, if it differs from the key used to encrypt,
 *                 or if any part of the blob was modified (the auth tag check fails).
 */
function decrypt(blob) {
  const key = getEncryptionKey();
  const iv = blob.subarray(0, IV_LENGTH);
  const tag = blob.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
  const ciphertext = blob.subarray(IV_LENGTH + TAG_LENGTH);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}

module.exports = {
  encrypt,
  decrypt
};
