/**
 * @module server
 * @description RESTful JWKS server that serves public keys in JWKS format
 * and issues signed JWTs for authentication, and registers users with
 * Argon2id-hashed passwords. Keys, users, and auth logs are stored in the SQLite
 * database (see database.js). Implements proper HTTP method enforcement and
 * RESTful status codes.
 *
 * Endpoints:
 *   GET  /.well-known/jwks.json - Serves unexpired public keys in JWKS format
 *   POST /auth                  - Issues a signed JWT (supports the ?expired query param);
 *                                 rate-limited to 10 requests/second per IP
 *   POST /register              - Registers a user and returns a generated UUIDv4 password
 */

const express = require('express');
const jwt = require('jsonwebtoken');
const { getKey, getValidKeys, createUser, getUserByUsername, updateLastLogin, insertAuthLog } = require('./database');
const { rowToJWK } = require('./keyManager');
const { createRateLimiter } = require('./rateLimiter');
const crypto = require('crypto');
const argon2 = require('argon2');

const app = express();
const PORT = 8080;

/**
 * Argon2id settings for hashing registered users' passwords. Argon2id is
 * deliberately slow and memory-hard, which makes brute-forcing stolen hashes
 * expensive. The salt is generated randomly per hash and stored, along with
 * these settings, in the encoded hash string.
 */
const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  timeCost: 3,
  memoryCost: 2 ** 16, // in KiB, so 64 MiB
  parallelism: 1,
  hashLength: 32,
  saltLength: 16
};

/**
 * Rate limiter for POST /auth: at most 10 requests per second per IP.
 * Requests over the limit get 429 Too Many Requests and never reach the /auth
 * handler, so they are not logged. Exported so tests can call
 * authRateLimiter.reset() between test cases.
 */
const authRateLimiter = createRateLimiter({ limit: 10, windowMs: 1000 });

/**
 * Extracts the username from a POST /auth request, used to find the user_id for
 * the auth log. Checks the JSON body first, then an HTTP Basic Authorization
 * header (base64 of "username:password"). The password is ignored.
 *
 * @param {import('express').Request} req - The incoming request.
 * @returns {string|null} The username, or null if none was provided.
 */
function getRequestUsername(req) {
  if (typeof req.body?.username === 'string' && req.body.username) {
    return req.body.username;
  } else if (req.headers['authorization']) {
    const authHeader = req.headers['authorization'];
    if (authHeader?.startsWith('Basic ')) {
      const base64Credentials = authHeader.slice('Basic '.length);
      const credentials = Buffer.from(base64Credentials, 'base64').toString('utf8');
      const [username] = credentials.split(':');
      return username;
    }
  }
  return null;
}

// Parse JSON request bodies, e.g. {"username": "userABC", "password": "password123"} from the test client
app.use(express.json());

/**
 * GET /.well-known/jwks.json
 *
 * Reads all unexpired keys from the database and returns their public keys
 * in standard JWKS format. Expired keys are excluded so verifiers only see
 * currently-valid keys.
 *
 * @returns {Object} 200 - A JWKS object containing an array of unexpired JWK public keys.
 * @returns {Object} 500 - Internal server error if key retrieval fails.
 */
app.get('/.well-known/jwks.json', (req, res) => {
  try {
    // Read valid keys from the database and derive a public JWK from each private key
    const validKeys = getValidKeys().map(rowToJWK);

    // Return all unexpired public keys in JWKS format
    return res.status(200).json({ keys: validKeys });
  } catch (error) {
    console.error("JWKS Error: ", error);
    return res.status(500).json({ error: "Internal Server Error while fetching JWKS." });
  }
});

/**
 * POST /auth
 *
 * Issues a JWT signed with a private key read from the database. By default,
 * the JWT is signed with an unexpired key. If the `expired` query parameter is
 * present (with any value), the JWT is signed with an expired key instead.
 * The token's exp claim always matches the signing key's expiry.
 *
 * Authentication is mocked for educational purposes: credentials sent as HTTP
 * Basic auth or a JSON body are accepted but not checked, and no body is required.
 *
 * Each successful request is logged to the auth_logs table with the request IP
 * and the user's id (null if the username isn't registered or wasn't provided).
 * If the user is registered, their last_login is also updated. Requests that fail
 * with a 500 are not logged.
 *
 * Runs behind authRateLimiter: an IP that sends more than 10 requests within one
 * second gets a 429 for the extra requests, and those requests are not logged.
 *
 * @queryParam {string} [expired] - If present, issue a JWT signed with an expired key.
 * @returns {string} 200 - A signed JWT string.
 * @returns {Object} 429 - Too Many Requests if the rate limit is exceeded (with a Retry-After header).
 * @returns {Object} 500 - Internal server error if no appropriate key is found or signing fails.
 */
app.post('/auth', authRateLimiter, (req, res) => {
  try {
    // Check if the "expired" query parameter is present (regardless of its value)
    const isExpiredRequested = req.query.expired !== undefined;

    // Read an expired or unexpired key from the database based on the query parameter
    const targetKeyRow = getKey(isExpiredRequested);

    // Return 500 if no appropriate key is found in the database
    if (!targetKeyRow) {
      return res.status(500).json({ error: "Appropriate key not found." });
    }

    // Create a mock payload (no real user verification for this project)
    const payload = {
      user: 'mock_user',
      exp: targetKeyRow.exp // Set the token's expiration to match the key's expiry
    };

    // Sign with the stored PEM private key using RS256, and put the kid (as a string) in the header
    const token = jwt.sign(payload, targetKeyRow.key, {
      algorithm: 'RS256',
      keyid: String(targetKeyRow.kid),
    });

    // Log the request IP and user ID (if any) to the auth_logs table
    const username = getRequestUsername(req);
    const user = username ? getUserByUsername(username) : null;
    const requestIP = req.ip || req.socket.remoteAddress || 'unknown';
    insertAuthLog(requestIP, user ? user.id : null);
    if (user) {
      updateLastLogin(user.id);
    }

    return res.status(200).send(token);
  } catch (error) {
    console.error("Auth Error: ", error);
    return res.status(500).json({ error: "Internal Server Error while generating JWT." });
  }
});

/**
 * POST /register
 *
 * Registers a new user. The server generates a random UUIDv4 password,
 * hashes it with Argon2id, and stores the user and hash in the users table.
 * The plaintext password is returned once in the response and never stored.
 *
 * @bodyParam {string} username - Required. Must be unique.
 * @bodyParam {string} [email] - Optional. Must be unique if given.
 * @returns {Object} 201 - { password: "<uuidv4>" }
 * @returns {Object} 400 - If username is missing.
 * @returns {Object} 409 - If the username or email is already registered.
 * @returns {Object} 500 - Internal server error if hashing or saving fails.
 */
app.post('/register', async (req, res) => {
  try {
    const { username, email } = req.body;
    if (typeof username !== 'string' || !username.trim()) {
      return res.status(400).json({ error: "Username is required." });
    }
    const password = crypto.randomUUID();
    const passwordHash = await argon2.hash(password, ARGON2_OPTIONS);
    createUser(username, passwordHash, email);

    return res.status(201).json({ password });
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: "Username or email already exists." });
    }
    console.error("Registration Error: ", error);
    return res.status(500).json({ error: "Internal Server Error during registration." });
  }
});

/**
 * Method Not Allowed handlers.
 *
 * RESTful APIs must return 405 Method Not Allowed (not 404) when a valid
 * resource is accessed with an unsupported HTTP method. These app.all()
 * handlers catch any method not already handled by the specific route above.
 */
app.all('/.well-known/jwks.json', (req, res) => {
  res.set('Allow', 'GET');
  return res.status(405).json({ error: "Method Not Allowed." });
});

app.all('/auth', (req, res) => {
  res.set('Allow', 'POST');
  return res.status(405).json({ error: "Method Not Allowed." });
});

app.all('/register', (req, res) => {
  res.set('Allow', 'POST');
  return res.status(405).json({ error: "Method Not Allowed." });
});

/**
 * Catch-all handler for undefined routes.
 * Returns 404 Not Found for any request that doesn't match a defined endpoint.
 */
app.all('*', (req, res) => {
  return res.status(404).json({ error: "Not Found." });
});

// Start the web server only when run directly (not when imported for testing)
let server;
if (require.main === module) {
  server = app.listen(PORT, () => {
    console.log(`JWKS server running on http://localhost:${PORT}`);
  });
}

module.exports = { app, server, authRateLimiter };
