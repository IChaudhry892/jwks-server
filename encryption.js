const crypto = require('crypto');
const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // AES-GCM standard IV length
const TAG_LENGTH = 16; // AES-GCM standard tag length

function getEncryptionKey() {
  const secretKey = process.env.NOT_MY_KEY;
  if (!secretKey) {
    throw new Error('NOT_MY_KEY environment variable is not set.');
  }
  return crypto.createHash('sha256').update(secretKey).digest(); // Derive a 32-byte key from the secret
}

function encrypt(plaintext) {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]); // Prepend IV and tag to the ciphertext
}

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