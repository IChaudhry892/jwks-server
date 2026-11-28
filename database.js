/**
 * @module database
 * @description SQLite storage for the JWKS server's RSA private keys, registered users,
 * and authentication request logs.
 * Data is persisted to totally_not_my_privateKeys.db so it survives server restarts.
 * Private keys are AES-256-GCM encrypted before they're written (see encryption.js)
 * and decrypted when read, so the database file never holds plaintext keys.
 * Every query uses ? placeholders so values are always bound as data, never
 * concatenated into SQL, which prevents SQL injection.
 */

const Database = require('better-sqlite3');
const path = require('path');
const { encrypt, decrypt } = require('./encryption');

/**
 * A key row as returned by getKey() and getValidKeys(). In the database, the key
 * column holds the encrypted blob; these functions decrypt it before returning.
 *
 * @typedef {Object} KeyRow
 * @property {number} kid - Key ID, auto-assigned by SQLite (1, 2, 3, ...).
 * @property {string} key - The decrypted RSA private key as a PKCS#1 PEM string.
 * @property {number} exp - Unix timestamp (seconds) when this key expires.
 */

/**
 * A user row as returned by getUserByUsername(). The password hash is never selected.
 *
 * @typedef {Object} UserRow
 * @property {number} id - User ID, auto-assigned by SQLite.
 * @property {string} username - The user's unique username.
 */

/** @type {import('better-sqlite3').Database} Shared database connection, set by initializeDatabase(). */
let db;

/**
 * Opens (or creates) the database file and creates the keys, users, and auth_logs
 * tables if they don't exist. users is created before auth_logs because
 * auth_logs.user_id references it. Called automatically when this module is loaded.
 *
 * When NODE_ENV is 'test' (Jest sets this automatically), a throwaway in-memory
 * database is used instead, so tests never modify the real key file. Calling this
 * again in tests replaces the connection with a fresh, empty database.
 *
 * @returns {import('better-sqlite3').Database} The open database connection.
 */
function initializeDatabase() {
  const dbPath = process.env.NODE_ENV === 'test'
    ? ':memory:'
    : path.join(__dirname, 'totally_not_my_privateKeys.db');
  db = new Database(dbPath);

  // Schema required by the assignment
  db.exec(`
      CREATE TABLE IF NOT EXISTS keys(
        kid INTEGER PRIMARY KEY AUTOINCREMENT,
        key BLOB NOT NULL,
        exp INTEGER NOT NULL
      )
    `);

  db.exec(`
      CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        email TEXT UNIQUE,
        date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        last_login TIMESTAMP      
      )
    `);

  db.exec(`
      CREATE TABLE IF NOT EXISTS auth_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_ip TEXT NOT NULL,
        request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        user_id INTEGER,
        FOREIGN KEY(user_id) REFERENCES users(id)
      )
    `);

  console.log('Database initialized successfully.');

  return db;
}

/**
 * Returns the current database connection, e.g. so tests can inspect raw rows.
 *
 * @returns {import('better-sqlite3').Database} The open database connection.
 * @throws {Error} If initializeDatabase() hasn't been called yet.
 */
function getDatabase() {
  if (!db) {
    throw new Error('Database not initialized. Call initializeDatabase() first.');
  }
  return db;
}

/**
 * Saves a new user and their Argon2 password hash to the users table.
 * date_registered is filled in automatically by its DEFAULT CURRENT_TIMESTAMP.
 *
 * @param {string} username - The user's username (must be unique).
 * @param {string} passwordHash - The encoded Argon2id hash ($argon2id$v=19$...), never the plaintext password.
 * @param {string} [email] - The user's email (must be unique if given); stored as NULL when omitted.
 * @returns {number} The id SQLite assigned to the new user.
 * @throws {Error} With code 'SQLITE_CONSTRAINT_UNIQUE' if the username or email is already taken.
 */
function createUser(username, passwordHash, email) {
  const stmt = db.prepare('INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)');
  const info = stmt.run(username, passwordHash, email || null);
  return info.lastInsertRowid;
}

/**
 * Looks up a user by username, e.g. to find the user_id for an auth log entry.
 *
 * @param {string} username - The username to look up.
 * @returns {UserRow|undefined} The user's id and username, or undefined if no such user exists.
 */
function getUserByUsername(username) {
  const stmt = db.prepare('SELECT id, username FROM users WHERE username = ?');
  return stmt.get(username);
}

/**
 * Sets a user's last_login to the current time (UTC).
 *
 * @param {number} userId - The id of the user who just authenticated.
 * @returns {void}
 */
function updateLastLogin(userId) {
  const stmt = db.prepare('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?');
  stmt.run(userId);
}

/**
 * Records a successful POST /auth request in the auth_logs table.
 * request_timestamp is set to the current time (UTC).
 *
 * @param {string} requestIP - The IP address the request came from.
 * @param {number|null} [userId] - The id of the user who authenticated, or null if the
 *                                 username isn't registered or wasn't provided.
 * @returns {number} The id SQLite assigned to the new log entry.
 */
function insertAuthLog(requestIP, userId) {
  const stmt = db.prepare('INSERT INTO auth_logs (request_ip, user_id, request_timestamp) VALUES (?, ?, CURRENT_TIMESTAMP)');
  const info = stmt.run(requestIP, userId || null);
  return info.lastInsertRowid;
}

/**
 * Encrypts a private key with AES-256-GCM and saves it, along with its expiry, to the database.
 *
 * @param {string} pem - The RSA private key as a PKCS#1 PEM string (plaintext).
 * @param {number} exp - Unix timestamp (seconds) when the key expires.
 * @returns {number} The kid SQLite assigned to the new row.
 * @throws {Error} If NOT_MY_KEY is not set.
 */
function insertKey(pem, exp) {
  const stmt = db.prepare('INSERT INTO keys (key, exp) VALUES (?, ?)');
  const info = stmt.run(encrypt(pem), exp);
  return info.lastInsertRowid;
}

/**
 * Reads a single key from the database, either a valid (unexpired) one or an expired one,
 * and decrypts its private key.
 *
 * @param {boolean} expired - If true, return a key whose exp is now or in the past;
 *                            if false, return a key whose exp is in the future.
 * @returns {KeyRow|undefined} The matching row with a decrypted PEM, or undefined if no such key exists.
 * @throws {Error} If NOT_MY_KEY is not set, or the key can't be decrypted (wrong key or tampered data).
 */
function getKey(expired) {
  const currentTime = Math.floor(Date.now() / 1000);

  const sql = expired
    ? 'SELECT kid, key, exp FROM keys WHERE exp <= ? LIMIT 1'
    : 'SELECT kid, key, exp FROM keys WHERE exp > ? LIMIT 1';
  const row = db.prepare(sql).get(currentTime);
  if (row) {
    row.key = decrypt(row.key);
  }
  return row;
}

/**
 * Reads all valid (unexpired) keys from the database and decrypts their private keys.
 * Used to build the JWKS response.
 *
 * @returns {KeyRow[]} All rows whose exp is in the future, with decrypted PEMs (empty if there are none).
 * @throws {Error} If NOT_MY_KEY is not set, or a key can't be decrypted (wrong key or tampered data).
 */
function getValidKeys() {
  const currentTime = Math.floor(Date.now() / 1000);
  const stmt = db.prepare('SELECT kid, key, exp FROM keys WHERE exp > ?');

  const rows = stmt.all(currentTime);
  return rows.map(row => {
    row.key = decrypt(row.key);
    return row;
  });
}

// Open the database as soon as this module is required, so keyManager and server share one connection
initializeDatabase();

module.exports = {
  initializeDatabase,
  getDatabase,
  insertKey,
  getKey,
  createUser,
  getUserByUsername,
  updateLastLogin,
  insertAuthLog,
  getValidKeys
};
