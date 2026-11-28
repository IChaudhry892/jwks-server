/**
 * Endpoint tests for server.js using Supertest: the JWKS endpoint, POST /auth
 * (valid and expired, with JSON and Basic auth credentials), POST /register,
 * auth request logging, POST /auth rate limiting, HTTP method enforcement,
 * unknown routes, and 500 error handling.
 *
 * Tests run against an in-memory database (NODE_ENV=test); loading keyManager
 * adds one valid and one expired key. tests/setup.js provides a throwaway NOT_MY_KEY.
 * The /auth rate limiter is reset before every test so earlier tests' requests
 * don't push later ones over the limit.
 */

const crypto = require('crypto');
const request = require('supertest');
const jwt = require('jsonwebtoken');
const argon2 = require('argon2');
const { app, authRateLimiter } = require('../server');
const { getKey, getDatabase } = require('../database');

/** Matches a version 4 UUID, e.g. 1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed. */
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** The start of every hash made with the server's ARGON2_OPTIONS. */
const ARGON2_PREFIX = '$argon2id$v=19$m=65536,t=3,p=1$';

/** @type {number} Counter used to give every test its own usernames, since the database is shared. */
let userCounter = 0;

/**
 * Returns a username no other test has used.
 *
 * @param {string} [base='user'] - A readable prefix.
 * @returns {string} The unique username.
 */
function uniqueUsername(base = 'user') {
  userCounter++;
  return `${base}${userCounter}`;
}

/**
 * Registers a user through POST /register.
 *
 * @param {Object} body - The JSON body to send, e.g. { username, email }.
 * @returns {Promise<import('supertest').Response>} The response.
 */
function register(body) {
  return request(app).post('/register').send(body);
}

/** @returns {Object|undefined} The users row for a username, including the password hash. */
function getUserRow(username) {
  return getDatabase().prepare('SELECT * FROM users WHERE username = ?').get(username);
}

/** @returns {number} The number of rows in auth_logs. */
function countAuthLogs() {
  return getDatabase().prepare('SELECT COUNT(*) AS count FROM auth_logs').get().count;
}

/** @returns {Object|undefined} The most recent auth_logs row. */
function latestAuthLog() {
  return getDatabase().prepare('SELECT * FROM auth_logs ORDER BY id DESC LIMIT 1').get();
}

/**
 * Verifies a JWT against the JWKS endpoint the same way the gradebot does:
 * find the JWK whose kid matches the token header, then check the signature with it.
 *
 * @param {string} token - The JWT returned by POST /auth.
 * @returns {Promise<Object>} The verified token payload.
 * @throws {Error} If no JWK matches the token's kid, or the signature or expiry check fails.
 */
async function verifyWithJwks(token) {
  const { header } = jwt.decode(token, { complete: true });
  const jwksRes = await request(app).get('/.well-known/jwks.json');
  const jwk = jwksRes.body.keys.find(key => key.kid === header.kid);

  if (!jwk) {
    throw new Error(`No JWK found for kid ${header.kid}`);
  }
  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  return jwt.verify(token, publicKey, { algorithms: ['RS256'] });
}

beforeEach(() => {
  // Every test starts with an empty rate limiter
  authRateLimiter.reset();
});

describe('GET /.well-known/jwks.json', () => {
  test('should return 200 with a valid JWKS response', async () => {
    const res = await request(app).get('/.well-known/jwks.json');
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('keys');
    expect(Array.isArray(res.body.keys)).toBe(true);
  });

  test('should return only keys with the required JWK fields', async () => {
    const res = await request(app).get('/.well-known/jwks.json');

    // Every key returned should have required JWK fields
    for (const key of res.body.keys) {
      expect(key).toHaveProperty('kid');
      expect(key).toHaveProperty('kty', 'RSA');
      expect(key).toHaveProperty('alg', 'RS256');
      expect(key).toHaveProperty('use', 'sig');
      expect(key).toHaveProperty('n');
      expect(key).toHaveProperty('e');
    }
  });

  test('should return keys with kid, alg, use, kty, n, and e fields', async () => {
    const res = await request(app).get('/.well-known/jwks.json');
    expect(res.body.keys.length).toBeGreaterThanOrEqual(1);

    const key = res.body.keys[0];
    expect(key).toHaveProperty('kid');
    expect(key).toHaveProperty('kty', 'RSA');
    expect(key).toHaveProperty('alg', 'RS256');
    expect(key).toHaveProperty('use', 'sig');
    expect(key).toHaveProperty('n');
    expect(key).toHaveProperty('e');
  });

  test('should not include expired keys in JWKS', async () => {
    // Read an expired key straight from the database
    const expiredRow = getKey(true);
    expect(expiredRow).toBeDefined();

    const res = await request(app).get('/.well-known/jwks.json');
    const returnedKids = res.body.keys.map(key => key.kid);

    expect(returnedKids).not.toContain(String(expiredRow.kid));
  });

  test('should include the valid key from the database with kid as a string', async () => {
    const validRow = getKey(false);

    const res = await request(app).get('/.well-known/jwks.json');
    const returnedKids = res.body.keys.map(key => key.kid);

    expect(returnedKids).toContain(String(validRow.kid));
  });
});

describe('POST /auth', () => {
  test('should return 200 with a valid JWT', async () => {
    const res = await request(app).post('/auth');
    expect(res.status).toBe(200);
    expect(res.text).toBeTruthy();

    // JWT should have 3 dot-separated parts
    const parts = res.text.split('.');
    expect(parts.length).toBe(3);
  });

  test('should return a JWT with a kid in the header', async () => {
    const res = await request(app).post('/auth');
    const decoded = jwt.decode(res.text, { complete: true });

    expect(decoded).not.toBeNull();
    expect(decoded.header).toHaveProperty('kid');
    expect(decoded.header).toHaveProperty('alg', 'RS256');
  });

  test('should return a JWT with an unexpired exp claim', async () => {
    const res = await request(app).post('/auth');
    const decoded = jwt.decode(res.text, { complete: true });
    const currentTime = Math.floor(Date.now() / 1000);

    expect(decoded.payload.exp).toBeGreaterThan(currentTime);
  });

  test('should return a JWT whose kid exists in JWKS', async () => {
    const authRes = await request(app).post('/auth');
    const decoded = jwt.decode(authRes.text, { complete: true });
    const tokenKid = decoded.header.kid;

    const jwksRes = await request(app).get('/.well-known/jwks.json');
    const jwksKids = jwksRes.body.keys.map(key => key.kid);

    expect(jwksKids).toContain(tokenKid);
  });

  test('should return a JWT whose signature verifies against the JWKS', async () => {
    const res = await request(app).post('/auth');
    const payload = await verifyWithJwks(res.text);
    expect(payload).toHaveProperty('user', 'mock_user');
  });

  test('should sign with the valid key from the database and match its exp', async () => {
    const validRow = getKey(false);

    const res = await request(app).post('/auth');
    const decoded = jwt.decode(res.text, { complete: true });

    expect(decoded.header.kid).toBe(String(validRow.kid));
    expect(decoded.payload.exp).toBe(validRow.exp);
  });

  test('should accept a JSON body (as sent by the gradebot)', async () => {
    const res = await request(app)
      .post('/auth')
      .send({ username: 'userABC', password: 'password123' });

    expect(res.status).toBe(200);
    await expect(verifyWithJwks(res.text)).resolves.toBeDefined();
  });

  test('should accept HTTP Basic auth (as sent by the gradebot)', async () => {
    const res = await request(app)
      .post('/auth')
      .auth('userABC', 'password123');

    expect(res.status).toBe(200);
    await expect(verifyWithJwks(res.text)).resolves.toBeDefined();
  });

  test('should still issue a JWT for a registered user with the wrong password (auth is mocked)', async () => {
    const username = uniqueUsername('mocked');
    await register({ username });

    const res = await request(app).post('/auth').send({ username, password: 'not-the-real-password' });
    expect(res.status).toBe(200);
    await expect(verifyWithJwks(res.text)).resolves.toBeDefined();
  });
});

describe('POST /auth?expired=true', () => {
  test('should return 200 with a JWT signed by an expired key', async () => {
    const res = await request(app).post('/auth').query({ expired: 'true' });
    expect(res.status).toBe(200);
    expect(res.text).toBeTruthy();
  });

  test('should return a JWT with an expired exp claim', async () => {
    const res = await request(app).post('/auth').query({ expired: 'true' });
    const decoded = jwt.decode(res.text, { complete: true });
    const currentTime = Math.floor(Date.now() / 1000);

    expect(decoded.payload.exp).toBeLessThan(currentTime);
  });

  test('should return a JWT whose kid is NOT in JWKS', async () => {
    const authRes = await request(app).post('/auth').query({ expired: 'true' });
    const decoded = jwt.decode(authRes.text, { complete: true });
    const tokenKid = decoded.header.kid;

    const jwksRes = await request(app).get('/.well-known/jwks.json');
    const jwksKids = jwksRes.body.keys.map(key => key.kid);

    // Expired key's kid should not be in the JWKS response
    expect(jwksKids).not.toContain(tokenKid);
  });

  test('should sign with the expired key from the database and match its exp', async () => {
    const expiredRow = getKey(true);

    const res = await request(app).post('/auth').query({ expired: 'true' });
    const decoded = jwt.decode(res.text, { complete: true });

    expect(decoded.header.kid).toBe(String(expiredRow.kid));
    expect(decoded.payload.exp).toBe(expiredRow.exp);
  });

  test('should treat the expired parameter as present even without a value', async () => {
    const res = await request(app).post('/auth?expired');
    const decoded = jwt.decode(res.text, { complete: true });

    expect(decoded.header.kid).toBe(String(getKey(true).kid));
  });

  test('should fail verification against the JWKS', async () => {
    const res = await request(app).post('/auth').query({ expired: 'true' });
    await expect(verifyWithJwks(res.text)).rejects.toThrow();
  });
});

describe('POST /register', () => {
  test('should return 201 with a UUIDv4 password', async () => {
    const res = await register({ username: uniqueUsername(), email: `${uniqueUsername()}@example.com` });

    expect(res.status).toBe(201);
    expect(res.headers['content-type']).toMatch(/application\/json/);
    expect(Object.keys(res.body)).toEqual(['password']);
    expect(res.body.password).toMatch(UUID_V4);
  });

  test('should generate a different password for each user', async () => {
    const res1 = await register({ username: uniqueUsername() });
    const res2 = await register({ username: uniqueUsername() });

    expect(res1.body.password).not.toBe(res2.body.password);
  });

  test('should save the user with their username and email', async () => {
    const username = uniqueUsername('saved');
    const email = `${username}@example.com`;
    await register({ username, email });

    const row = getUserRow(username);
    expect(row).toMatchObject({ username, email, last_login: null });
    expect(row.date_registered).toBeTruthy();
  });

  test('should store email as NULL when it is not provided', async () => {
    const username = uniqueUsername('noemail');
    const res = await register({ username });

    expect(res.status).toBe(201);
    expect(getUserRow(username).email).toBeNull();
  });

  test('should hash the password with Argon2id using the configured settings', async () => {
    const username = uniqueUsername('hashed');
    await register({ username });

    expect(getUserRow(username).password_hash.startsWith(ARGON2_PREFIX)).toBe(true);
  });

  test('should store a hash that verifies against the returned password', async () => {
    const username = uniqueUsername('verify');
    const { body } = await register({ username });
    const { password_hash } = getUserRow(username);

    await expect(argon2.verify(password_hash, body.password)).resolves.toBe(true);
    await expect(argon2.verify(password_hash, 'wrong-password')).resolves.toBe(false);
  });

  test('should never store the plaintext password', async () => {
    const username = uniqueUsername('plaintext');
    const { body } = await register({ username });

    expect(JSON.stringify(getUserRow(username))).not.toContain(body.password);
  });

  test('should use a random salt, so two users never share a hash', async () => {
    const user1 = uniqueUsername();
    const user2 = uniqueUsername();
    await register({ username: user1 });
    await register({ username: user2 });

    expect(getUserRow(user1).password_hash).not.toBe(getUserRow(user2).password_hash);
  });

  test('should return 409 for a username that is already registered', async () => {
    const username = uniqueUsername('taken');
    await register({ username });

    const res = await register({ username });
    expect(res.status).toBe(409);
    expect(res.body).toEqual({ error: 'Username or email already exists.' });
  });

  test('should return 409 for an email that is already registered', async () => {
    const email = `${uniqueUsername('shared')}@example.com`;
    await register({ username: uniqueUsername(), email });

    const res = await register({ username: uniqueUsername(), email });
    expect(res.status).toBe(409);
  });

  test('should not add a user when registration fails with 409', async () => {
    const username = uniqueUsername('once');
    await register({ username });
    const countBefore = getDatabase().prepare('SELECT COUNT(*) AS count FROM users').get().count;

    await register({ username });
    const countAfter = getDatabase().prepare('SELECT COUNT(*) AS count FROM users').get().count;
    expect(countAfter).toBe(countBefore);
  });

  test.each([
    ['is missing', { email: 'nobody@example.com' }],
    ['is an empty string', { username: '' }],
    ['is only whitespace', { username: '   ' }],
    ['is not a string', { username: 12345 }],
  ])('should return 400 when the username %s', async (_description, body) => {
    const res = await register(body);

    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: 'Username is required.' });
  });

  test('should return 400 when there is no request body', async () => {
    const res = await request(app).post('/register');
    expect(res.status).toBe(400);
  });

  test('should not be rate limited like /auth', async () => {
    // Use up the /auth limit, then make sure /register still works
    await Promise.all(Array.from({ length: 10 }, () => request(app).post('/auth')));

    const res = await register({ username: uniqueUsername('unlimited') });
    expect(res.status).toBe(201);
  });
});

describe('Auth request logging', () => {
  test('should log a successful request with a JSON body and the user id', async () => {
    const username = uniqueUsername('jsonlog');
    await register({ username });
    const { id } = getUserRow(username);

    await request(app).post('/auth').send({ username, password: 'anything' });

    expect(latestAuthLog()).toMatchObject({ user_id: id });
  });

  test('should log a successful request with Basic auth and the user id', async () => {
    const username = uniqueUsername('basiclog');
    await register({ username });
    const { id } = getUserRow(username);

    await request(app).post('/auth').auth(username, 'anything');

    expect(latestAuthLog()).toMatchObject({ user_id: id });
  });

  test('should log the request IP and a timestamp', async () => {
    await request(app).post('/auth');

    const log = latestAuthLog();
    // Supertest connects over localhost (IPv4-mapped IPv6 or ::1)
    expect(log.request_ip).toMatch(/127\.0\.0\.1|::1/);
    expect(log.request_timestamp).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  });

  test('should add exactly one log row per successful request', async () => {
    const before = countAuthLogs();

    await request(app).post('/auth');
    await request(app).post('/auth').query({ expired: 'true' });

    expect(countAuthLogs()).toBe(before + 2);
  });

  test('should log user_id as NULL for an unregistered user (like the gradebot\'s userABC)', async () => {
    await request(app).post('/auth').send({ username: 'not-registered', password: 'password123' });
    expect(latestAuthLog().user_id).toBeNull();
  });

  test('should log user_id as NULL when no credentials are sent', async () => {
    await request(app).post('/auth');
    expect(latestAuthLog().user_id).toBeNull();
  });

  test('should log user_id as NULL for a non-Basic Authorization header', async () => {
    const res = await request(app).post('/auth').set('Authorization', 'Bearer some-token');

    expect(res.status).toBe(200);
    expect(latestAuthLog().user_id).toBeNull();
  });

  test('should still return a JWT and log NULL for a non-string username', async () => {
    const res = await request(app).post('/auth').send({ username: { not: 'a string' } });

    expect(res.status).toBe(200);
    expect(latestAuthLog().user_id).toBeNull();
  });

  test('should prefer the JSON body username over the Basic auth header', async () => {
    const bodyUser = uniqueUsername('body');
    const headerUser = uniqueUsername('header');
    await register({ username: bodyUser });
    await register({ username: headerUser });

    await request(app).post('/auth').auth(headerUser, 'x').send({ username: bodyUser });

    expect(latestAuthLog().user_id).toBe(getUserRow(bodyUser).id);
  });

  test('should update last_login for a registered user', async () => {
    const username = uniqueUsername('lastlogin');
    await register({ username });
    expect(getUserRow(username).last_login).toBeNull();

    await request(app).post('/auth').send({ username });

    expect(getUserRow(username).last_login).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  });

  test('should log /auth?expired requests too', async () => {
    const before = countAuthLogs();
    await request(app).post('/auth').query({ expired: 'true' });
    expect(countAuthLogs()).toBe(before + 1);
  });

  test('should not log requests to other endpoints or methods', async () => {
    const before = countAuthLogs();

    await request(app).get('/auth');            // 405
    await request(app).get('/.well-known/jwks.json');
    await register({ username: uniqueUsername() });

    expect(countAuthLogs()).toBe(before);
  });

  test('should support the full flow: register, then authenticate with the returned password', async () => {
    const username = uniqueUsername('flow');
    const { body } = await register({ username, email: `${username}@example.com` });

    const authRes = await request(app).post('/auth').send({ username, password: body.password });

    expect(authRes.status).toBe(200);
    await expect(verifyWithJwks(authRes.text)).resolves.toBeDefined();
    expect(latestAuthLog().user_id).toBe(getUserRow(username).id);
  });
});

describe('POST /auth rate limiting', () => {
  /** @type {number} The frozen time (ms) returned by Date.now(), so all burst requests fall in one window. */
  let fakeNow;

  beforeEach(() => {
    fakeNow = Date.now();
    jest.spyOn(Date, 'now').mockImplementation(() => fakeNow);
  });

  afterEach(() => {
    Date.now.mockRestore();
  });

  /**
   * Sends several POST /auth requests at once.
   *
   * @param {number} count - How many requests to send.
   * @param {Object} [query] - Optional query parameters, e.g. { expired: 'true' }.
   * @returns {Promise<import('supertest').Response[]>} The responses.
   */
  function burst(count, query = {}) {
    return Promise.all(Array.from({ length: count }, () => request(app).post('/auth').query(query)));
  }

  /** @returns {number} How many responses have the given status. */
  const countStatus = (responses, status) => responses.filter(res => res.status === status).length;

  test('should allow 10 requests per second and return 429 for the rest', async () => {
    const responses = await burst(15);

    expect(countStatus(responses, 200)).toBe(10);
    expect(countStatus(responses, 429)).toBe(5);
  });

  test('should send a Retry-After header and an error message with each 429', async () => {
    const responses = await burst(11);
    const rejected = responses.find(res => res.status === 429);

    expect(rejected.headers['retry-after']).toBe('1');
    expect(rejected.body).toEqual({ error: 'Too Many Requests.' });
  });

  test('should only log the requests that succeeded', async () => {
    const before = countAuthLogs();
    await burst(15);
    expect(countAuthLogs()).toBe(before + 10);
  });

  test('should allow requests again once the 1-second window has passed', async () => {
    await burst(10);
    expect((await request(app).post('/auth')).status).toBe(429);

    fakeNow += 1000;
    expect((await request(app).post('/auth')).status).toBe(200);
  });

  test('should count /auth and /auth?expired toward the same limit', async () => {
    await burst(10);

    const res = await request(app).post('/auth').query({ expired: 'true' });
    expect(res.status).toBe(429);
  });

  test('should not limit the JWKS endpoint', async () => {
    await burst(10);

    const responses = await Promise.all(
      Array.from({ length: 15 }, () => request(app).get('/.well-known/jwks.json'))
    );
    expect(countStatus(responses, 200)).toBe(15);
  });

  test('should not count other methods on /auth toward the limit', async () => {
    await Promise.all(Array.from({ length: 20 }, () => request(app).get('/auth')));

    const responses = await burst(10);
    expect(countStatus(responses, 200)).toBe(10);
  });
});

describe('HTTP method enforcement', () => {
  test('POST to /.well-known/jwks.json should return 405', async () => {
    const res = await request(app).post('/.well-known/jwks.json');
    expect(res.status).toBe(405);
  });

  test('PUT to /.well-known/jwks.json should return 405', async () => {
    const res = await request(app).put('/.well-known/jwks.json');
    expect(res.status).toBe(405);
  });

  test('DELETE to /.well-known/jwks.json should return 405', async () => {
    const res = await request(app).delete('/.well-known/jwks.json');
    expect(res.status).toBe(405);
  });

  test('PATCH to /.well-known/jwks.json should return 405', async () => {
    const res = await request(app).patch('/.well-known/jwks.json');
    expect(res.status).toBe(405);
  });

  test('GET to /auth should return 405', async () => {
    const res = await request(app).get('/auth');
    expect(res.status).toBe(405);
  });

  test('PUT to /auth should return 405', async () => {
    const res = await request(app).put('/auth');
    expect(res.status).toBe(405);
  });

  test('DELETE to /auth should return 405', async () => {
    const res = await request(app).delete('/auth');
    expect(res.status).toBe(405);
  });

  test('PATCH to /auth should return 405', async () => {
    const res = await request(app).patch('/auth');
    expect(res.status).toBe(405);
  });

  test.each(['get', 'put', 'delete', 'patch'])('%s to /register should return 405 with Allow: POST', async method => {
    const res = await request(app)[method]('/register');

    expect(res.status).toBe(405);
    expect(res.headers.allow).toBe('POST');
  });
});

describe('Unknown routes', () => {
  test('GET to unknown path should return 404', async () => {
    const res = await request(app).get('/nonexistent');
    expect(res.status).toBe(404);
  });

  test('POST to unknown path should return 404', async () => {
    const res = await request(app).post('/unknown');
    expect(res.status).toBe(404);
  });
});

describe('Error handling', () => {
  /**
   * Loads a separate copy of the server whose database module is replaced
   * with the given fake, so database failures can be simulated. The copy also
   * gets its own, empty rate limiter.
   *
   * @param {Object} fakeDatabase - Stand-in for database.js with the functions the test needs
   *                                (getKey, getValidKeys, createUser, insertAuthLog, ...).
   * @returns {import('express').Express} The isolated Express app.
   */
  function loadAppWithDatabase(fakeDatabase) {
    let isolatedApp;
    jest.isolateModules(() => {
      jest.doMock('../database', () => fakeDatabase);
      jest.doMock('../keyManager', () => ({ rowToJWK: jest.fn() }));
      isolatedApp = require('../server').app;
    });
    return isolatedApp;
  }

  /** A real PEM, so signing succeeds and the request reaches the logging step. */
  const { privateKey: REAL_PEM } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  beforeAll(() => {
    // Silence the expected error logs from the catch blocks
    jest.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterAll(() => {
    console.error.mockRestore();
    jest.dontMock('../database');
    jest.dontMock('../keyManager');
  });

  test('POST /auth should return 500 when no matching key exists', async () => {
    const brokenApp = loadAppWithDatabase({ getKey: () => undefined, getValidKeys: () => [] });

    const res = await request(brokenApp).post('/auth');
    expect(res.status).toBe(500);
    expect(res.body).toHaveProperty('error', 'Appropriate key not found.');
  });

  test('POST /auth should return 500 when signing fails', async () => {
    const now = Math.floor(Date.now() / 1000);
    const brokenApp = loadAppWithDatabase({
      getKey: () => ({ kid: 1, key: 'not-a-real-pem', exp: now + 3600 }),
      getValidKeys: () => [],
    });

    const res = await request(brokenApp).post('/auth');
    expect(res.status).toBe(500);
  });

  test('POST /auth should not log a request that fails with 500', async () => {
    const insertAuthLog = jest.fn();
    const brokenApp = loadAppWithDatabase({ getKey: () => undefined, getValidKeys: () => [], insertAuthLog });

    await request(brokenApp).post('/auth');
    expect(insertAuthLog).not.toHaveBeenCalled();
  });

  test('POST /auth should return 500 when writing the auth log fails', async () => {
    const now = Math.floor(Date.now() / 1000);
    const brokenApp = loadAppWithDatabase({
      getKey: () => ({ kid: 1, key: REAL_PEM, exp: now + 3600 }),
      getValidKeys: () => [],
      getUserByUsername: () => undefined,
      insertAuthLog: () => { throw new Error('database is locked'); },
    });

    const res = await request(brokenApp).post('/auth');
    expect(res.status).toBe(500);
    expect(res.body).toHaveProperty('error', 'Internal Server Error while generating JWT.');
  });

  test('GET /.well-known/jwks.json should return 500 when the database query fails', async () => {
    const brokenApp = loadAppWithDatabase({
      getKey: () => undefined,
      getValidKeys: () => { throw new Error('database unavailable'); },
    });

    const res = await request(brokenApp).get('/.well-known/jwks.json');
    expect(res.status).toBe(500);
  });

  test('POST /register should return 500 for an unexpected database error', async () => {
    const brokenApp = loadAppWithDatabase({
      getKey: () => undefined,
      getValidKeys: () => [],
      createUser: () => { throw new Error('disk I/O error'); },
    });

    const res = await request(brokenApp).post('/register').send({ username: 'anyone' });
    expect(res.status).toBe(500);
    expect(res.body).toHaveProperty('error', 'Internal Server Error during registration.');
  });
});
