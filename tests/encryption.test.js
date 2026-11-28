/**
 * Unit tests for encryption.js: AES-256-GCM round trips, random IVs, the
 * iv + authTag + ciphertext layout, tamper detection, and NOT_MY_KEY handling.
 *
 * tests/setup.js sets a throwaway NOT_MY_KEY before these tests run. Tests that
 * change it restore the original value afterwards.
 */

const crypto = require('crypto');
const { encrypt, decrypt } = require('../encryption');

/** Byte lengths of the parts packed into each encrypted blob. */
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

/** A real PKCS#1 PEM, like the ones keyManager.js stores. */
const { privateKey: SAMPLE_PEM } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
});

/** @type {string|undefined} NOT_MY_KEY as set by tests/setup.js, restored after each test. */
let originalKey;

beforeEach(() => {
  originalKey = process.env.NOT_MY_KEY;
});

afterEach(() => {
  process.env.NOT_MY_KEY = originalKey;
});

describe('encrypt() and decrypt()', () => {
  test('should round-trip a PEM private key', () => {
    expect(decrypt(encrypt(SAMPLE_PEM))).toBe(SAMPLE_PEM);
  });

  test('should round-trip an empty string and non-ASCII text', () => {
    expect(decrypt(encrypt(''))).toBe('');
    expect(decrypt(encrypt('héllo wörld ✓'))).toBe('héllo wörld ✓');
  });

  test('should return a Buffer laid out as iv + authTag + ciphertext', () => {
    const blob = encrypt(SAMPLE_PEM);

    expect(Buffer.isBuffer(blob)).toBe(true);
    // GCM is a stream mode, so the ciphertext is the same length as the plaintext
    expect(blob.length).toBe(IV_LENGTH + TAG_LENGTH + Buffer.byteLength(SAMPLE_PEM));
  });

  test('should not contain the plaintext', () => {
    const blob = encrypt(SAMPLE_PEM);

    expect(blob.includes('BEGIN RSA PRIVATE KEY')).toBe(false);
    expect(blob.toString('utf8')).not.toContain(SAMPLE_PEM);
  });

  test('should use a random IV, so the same plaintext encrypts differently each time', () => {
    const blob1 = encrypt(SAMPLE_PEM);
    const blob2 = encrypt(SAMPLE_PEM);

    expect(blob1.equals(blob2)).toBe(false);
    expect(blob1.subarray(0, IV_LENGTH).equals(blob2.subarray(0, IV_LENGTH))).toBe(false);
    // Both still decrypt to the same plaintext
    expect(decrypt(blob1)).toBe(decrypt(blob2));
  });
});

describe('tamper detection (GCM auth tag)', () => {
  /**
   * Returns a copy of the blob with one byte flipped.
   *
   * @param {Buffer} blob - An encrypted blob from encrypt().
   * @param {number} index - The byte to flip.
   * @returns {Buffer} The modified copy.
   */
  function flipByte(blob, index) {
    const copy = Buffer.from(blob);
    copy[index] ^= 0xff;
    return copy;
  }

  test('should throw if the ciphertext was modified', () => {
    const blob = encrypt(SAMPLE_PEM);
    expect(() => decrypt(flipByte(blob, blob.length - 1))).toThrow();
  });

  test('should throw if the auth tag was modified', () => {
    const blob = encrypt(SAMPLE_PEM);
    expect(() => decrypt(flipByte(blob, IV_LENGTH))).toThrow();
  });

  test('should throw if the IV was modified', () => {
    const blob = encrypt(SAMPLE_PEM);
    expect(() => decrypt(flipByte(blob, 0))).toThrow();
  });
});

describe('NOT_MY_KEY handling', () => {
  test('should fail to decrypt with a different NOT_MY_KEY', () => {
    const blob = encrypt(SAMPLE_PEM);

    process.env.NOT_MY_KEY = 'a-different-key';
    expect(() => decrypt(blob)).toThrow();
  });

  test('should decrypt again once the original NOT_MY_KEY is restored', () => {
    const blob = encrypt(SAMPLE_PEM);

    process.env.NOT_MY_KEY = 'a-different-key';
    expect(() => decrypt(blob)).toThrow();

    process.env.NOT_MY_KEY = originalKey;
    expect(decrypt(blob)).toBe(SAMPLE_PEM);
  });

  test('should accept a NOT_MY_KEY of any length (it is hashed to 32 bytes)', () => {
    for (const secret of ['x', 'a'.repeat(1000)]) {
      process.env.NOT_MY_KEY = secret;
      expect(decrypt(encrypt(SAMPLE_PEM))).toBe(SAMPLE_PEM);
    }
  });

  test('encrypt() should throw if NOT_MY_KEY is not set', () => {
    delete process.env.NOT_MY_KEY;
    expect(() => encrypt(SAMPLE_PEM)).toThrow('NOT_MY_KEY environment variable is not set.');
  });

  test('decrypt() should throw if NOT_MY_KEY is not set', () => {
    const blob = encrypt(SAMPLE_PEM);

    delete process.env.NOT_MY_KEY;
    expect(() => decrypt(blob)).toThrow('NOT_MY_KEY environment variable is not set.');
  });

  test('should throw if NOT_MY_KEY is an empty string', () => {
    process.env.NOT_MY_KEY = '';
    expect(() => encrypt(SAMPLE_PEM)).toThrow('NOT_MY_KEY environment variable is not set.');
  });
});
