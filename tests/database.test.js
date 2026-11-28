/**
 * Unit tests for database.js: table schemas (keys, users, auth_logs), encrypted
 * key storage (insertKey, getKey, getValidKeys), user storage (createUser,
 * getUserByUsername, updateLastLogin), auth logging (insertAuthLog), and SQL
 * injection safety of the parameterized queries.
 *
 * Tests run against an in-memory database (NODE_ENV=test), so the real key file
 * is never touched. tests/setup.js provides a throwaway NOT_MY_KEY.
 */

const {
  initializeDatabase,
  getDatabase,
  insertKey,
  getKey,
  getValidKeys,
  createUser,
  getUserByUsername,
  updateLastLogin,
  insertAuthLog,
} = require('../database');

/** @type {import('better-sqlite3').Database} Connection to the current test's fresh database. */
let db;

/** @returns {number} The current Unix timestamp in seconds. */
const now = () => Math.floor(Date.now() / 1000);

/**
 * Converts a SQLite CURRENT_TIMESTAMP value ("YYYY-MM-DD HH:MM:SS", UTC) to milliseconds.
 *
 * @param {string} timestamp - The SQLite timestamp.
 * @returns {number} Milliseconds since the Unix epoch.
 */
const sqliteTimeToMs = timestamp => new Date(timestamp.replace(' ', 'T') + 'Z').getTime();

/** Matches SQLite's CURRENT_TIMESTAMP format. */
const SQLITE_TIMESTAMP = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;

/** A stand-in Argon2 hash; database.js stores whatever hash string it's given. */
const FAKE_HASH = '$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA';

beforeAll(() => {
  // Silence the "Database initialized successfully." log from each fresh database
  jest.spyOn(console, 'log').mockImplementation(() => {});
});

afterAll(() => {
  console.log.mockRestore();
});

beforeEach(() => {
  // Each test starts with a fresh, empty in-memory database
  db = initializeDatabase();
});

describe('initializeDatabase()', () => {
  test('should create the keys table with kid, key, and exp columns', () => {
    const columns = db.prepare('PRAGMA table_info(keys)').all().map(col => col.name);
    expect(columns).toEqual(['kid', 'key', 'exp']);
  });

  test('should create the users table with the required columns', () => {
    const columns = db.prepare('PRAGMA table_info(users)').all().map(col => col.name);
    expect(columns).toEqual(['id', 'username', 'password_hash', 'email', 'date_registered', 'last_login']);
  });

  test('should create the users table with NOT NULL on username and password_hash', () => {
    const columns = db.prepare('PRAGMA table_info(users)').all();
    const notNull = Object.fromEntries(columns.map(col => [col.name, col.notnull === 1]));

    expect(notNull).toMatchObject({ username: true, password_hash: true, email: false, last_login: false });
  });

  test('should create the auth_logs table with the required columns', () => {
    const columns = db.prepare('PRAGMA table_info(auth_logs)').all().map(col => col.name);
    expect(columns).toEqual(['id', 'request_ip', 'request_timestamp', 'user_id']);
  });

  test('should make auth_logs.user_id a foreign key to users.id', () => {
    const [foreignKey] = db.prepare('PRAGMA foreign_key_list(auth_logs)').all();
    expect(foreignKey).toMatchObject({ table: 'users', from: 'user_id', to: 'id' });
  });

  test('should start with empty tables', () => {
    // Table names can't be ? parameters, so each query is written out in full
    expect(db.prepare('SELECT COUNT(*) AS count FROM keys').get().count).toBe(0);
    expect(db.prepare('SELECT COUNT(*) AS count FROM users').get().count).toBe(0);
    expect(db.prepare('SELECT COUNT(*) AS count FROM auth_logs').get().count).toBe(0);
  });
});

describe('getDatabase()', () => {
  test('should return the connection opened by initializeDatabase()', () => {
    expect(getDatabase()).toBe(db);
  });

  test('should return the new connection after initializeDatabase() is called again', () => {
    const newDb = initializeDatabase();
    expect(getDatabase()).toBe(newDb);
  });
});

describe('insertKey()', () => {
  test('should return auto-incrementing kids starting at 1', () => {
    expect(insertKey('pem-1', now() + 3600)).toBe(1);
    expect(insertKey('pem-2', now() + 3600)).toBe(2);
  });

  test('should store the key encrypted, not as plaintext', () => {
    const exp = now() + 3600;
    const kid = insertKey('my-pem-string', exp);

    const row = db.prepare('SELECT kid, key, exp FROM keys WHERE kid = ?').get(kid);
    expect(row.exp).toBe(exp);
    expect(Buffer.isBuffer(row.key)).toBe(true);
    expect(row.key.includes('my-pem-string')).toBe(false);
  });

  test('should never store an RSA PEM header in the database', () => {
    insertKey('-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----', now() + 3600);

    const row = db.prepare('SELECT key FROM keys').get();
    expect(row.key.includes('BEGIN RSA PRIVATE KEY')).toBe(false);
  });

  test('should encrypt the same key differently each time (random IV)', () => {
    insertKey('same-pem', now() + 3600);
    insertKey('same-pem', now() + 3600);

    const [row1, row2] = db.prepare('SELECT key FROM keys ORDER BY kid').all();
    expect(row1.key.equals(row2.key)).toBe(false);
  });

  test('should store SQL injection attempts as plain data', () => {
    // With ? placeholders the driver treats this as a string, not as SQL to execute
    const malicious = "'); DROP TABLE keys; --";
    insertKey(malicious, now() + 3600);

    expect(getKey(false).key).toBe(malicious);

    // The table still exists
    const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'keys'").get();
    expect(table).toBeDefined();
  });

  test('should throw if NOT_MY_KEY is not set', () => {
    const originalKey = process.env.NOT_MY_KEY;
    delete process.env.NOT_MY_KEY;
    try {
      expect(() => insertKey('pem', now() + 3600)).toThrow('NOT_MY_KEY');
    } finally {
      process.env.NOT_MY_KEY = originalKey;
    }
  });
});

describe('getKey()', () => {
  test('should return undefined when the table is empty', () => {
    expect(getKey(false)).toBeUndefined();
    expect(getKey(true)).toBeUndefined();
  });

  test('should return a valid key when expired is false', () => {
    insertKey('expired-pem', now() - 3600);
    const validKid = insertKey('valid-pem', now() + 3600);

    const row = getKey(false);
    expect(row.kid).toBe(validKid);
    expect(row.key).toBe('valid-pem');
    expect(row.exp).toBeGreaterThan(now());
  });

  test('should return an expired key when expired is true', () => {
    insertKey('valid-pem', now() + 3600);
    const expiredKid = insertKey('expired-pem', now() - 3600);

    const row = getKey(true);
    expect(row.kid).toBe(expiredKid);
    expect(row.key).toBe('expired-pem');
    expect(row.exp).toBeLessThanOrEqual(now());
  });

  test('should return the key decrypted, as a string', () => {
    insertKey('valid-pem', now() + 3600);

    const row = getKey(false);
    expect(typeof row.key).toBe('string');
    expect(row.key).toBe('valid-pem');
  });

  test('should return undefined if only the other kind of key exists', () => {
    insertKey('valid-pem', now() + 3600);
    expect(getKey(true)).toBeUndefined();

    db = initializeDatabase();
    insertKey('expired-pem', now() - 3600);
    expect(getKey(false)).toBeUndefined();
  });

  test('should throw if the key was encrypted with a different NOT_MY_KEY', () => {
    insertKey('valid-pem', now() + 3600);

    const originalKey = process.env.NOT_MY_KEY;
    process.env.NOT_MY_KEY = 'a-different-key';
    try {
      expect(() => getKey(false)).toThrow();
    } finally {
      process.env.NOT_MY_KEY = originalKey;
    }
  });
});

describe('getValidKeys()', () => {
  test('should return an empty array when there are no valid keys', () => {
    insertKey('expired-pem', now() - 3600);
    expect(getValidKeys()).toEqual([]);
  });

  test('should return all valid keys and exclude expired ones', () => {
    const valid1 = insertKey('valid-1', now() + 3600);
    insertKey('expired', now() - 3600);
    const valid2 = insertKey('valid-2', now() + 7200);

    const kids = getValidKeys().map(row => row.kid);
    expect(kids).toEqual([valid1, valid2]);
  });

  test('should return rows with kid, key, and exp fields, with each key decrypted', () => {
    insertKey('valid-1', now() + 3600);
    insertKey('valid-2', now() + 3600);

    const rows = getValidKeys();
    expect(rows.map(row => row.key)).toEqual(['valid-1', 'valid-2']);
    for (const row of rows) {
      expect(row).toHaveProperty('kid');
      expect(row).toHaveProperty('exp');
    }
  });

  test('should throw if a key was encrypted with a different NOT_MY_KEY', () => {
    insertKey('valid-pem', now() + 3600);

    const originalKey = process.env.NOT_MY_KEY;
    process.env.NOT_MY_KEY = 'a-different-key';
    try {
      expect(() => getValidKeys()).toThrow();
    } finally {
      process.env.NOT_MY_KEY = originalKey;
    }
  });
});

describe('createUser()', () => {
  test('should return auto-incrementing ids starting at 1', () => {
    expect(createUser('alice', FAKE_HASH, 'alice@example.com')).toBe(1);
    expect(createUser('bob', FAKE_HASH, 'bob@example.com')).toBe(2);
  });

  test('should store the username, password hash, and email', () => {
    const id = createUser('alice', FAKE_HASH, 'alice@example.com');

    const row = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    expect(row).toMatchObject({ id, username: 'alice', password_hash: FAKE_HASH, email: 'alice@example.com' });
  });

  test('should fill in date_registered automatically and leave last_login empty', () => {
    const id = createUser('alice', FAKE_HASH, 'alice@example.com');

    const row = db.prepare('SELECT date_registered, last_login FROM users WHERE id = ?').get(id);
    expect(row.date_registered).toMatch(SQLITE_TIMESTAMP);
    expect(Math.abs(sqliteTimeToMs(row.date_registered) - Date.now())).toBeLessThan(60_000);
    expect(row.last_login).toBeNull();
  });

  test('should store email as NULL when it is omitted', () => {
    const id = createUser('alice', FAKE_HASH);

    const row = db.prepare('SELECT email FROM users WHERE id = ?').get(id);
    expect(row.email).toBeNull();
  });

  test('should allow several users without an email', () => {
    // UNIQUE allows multiple NULLs in SQLite
    createUser('alice', FAKE_HASH);
    expect(() => createUser('bob', FAKE_HASH)).not.toThrow();
  });

  test('should throw SQLITE_CONSTRAINT_UNIQUE for a duplicate username', () => {
    createUser('alice', FAKE_HASH, 'alice@example.com');

    expect(() => createUser('alice', FAKE_HASH, 'other@example.com'))
      .toThrow(expect.objectContaining({ code: 'SQLITE_CONSTRAINT_UNIQUE' }));
  });

  test('should throw SQLITE_CONSTRAINT_UNIQUE for a duplicate email', () => {
    createUser('alice', FAKE_HASH, 'shared@example.com');

    expect(() => createUser('bob', FAKE_HASH, 'shared@example.com'))
      .toThrow(expect.objectContaining({ code: 'SQLITE_CONSTRAINT_UNIQUE' }));
  });

  test('should store SQL injection attempts as plain data', () => {
    const malicious = "x'); DROP TABLE users; --";
    createUser(malicious, FAKE_HASH);

    expect(getUserByUsername(malicious)).toMatchObject({ username: malicious });
    const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'users'").get();
    expect(table).toBeDefined();
  });
});

describe('getUserByUsername()', () => {
  test('should return the id and username of a registered user', () => {
    const id = createUser('alice', FAKE_HASH, 'alice@example.com');
    expect(getUserByUsername('alice')).toEqual({ id, username: 'alice' });
  });

  test('should not return the password hash', () => {
    createUser('alice', FAKE_HASH);
    expect(getUserByUsername('alice')).not.toHaveProperty('password_hash');
  });

  test('should return undefined for an unknown username', () => {
    createUser('alice', FAKE_HASH);
    expect(getUserByUsername('bob')).toBeUndefined();
  });

  test('should not match every user with an SQL injection attempt', () => {
    createUser('alice', FAKE_HASH);
    expect(getUserByUsername("' OR '1'='1")).toBeUndefined();
  });
});

describe('updateLastLogin()', () => {
  test('should set last_login to the current time', () => {
    const id = createUser('alice', FAKE_HASH);
    updateLastLogin(id);

    const { last_login } = db.prepare('SELECT last_login FROM users WHERE id = ?').get(id);
    expect(last_login).toMatch(SQLITE_TIMESTAMP);
    expect(Math.abs(sqliteTimeToMs(last_login) - Date.now())).toBeLessThan(60_000);
  });

  test('should only update the given user', () => {
    const aliceId = createUser('alice', FAKE_HASH);
    const bobId = createUser('bob', FAKE_HASH);
    updateLastLogin(aliceId);

    const bob = db.prepare('SELECT last_login FROM users WHERE id = ?').get(bobId);
    expect(bob.last_login).toBeNull();
  });
});

describe('insertAuthLog()', () => {
  test('should return auto-incrementing ids starting at 1', () => {
    expect(insertAuthLog('127.0.0.1', null)).toBe(1);
    expect(insertAuthLog('127.0.0.1', null)).toBe(2);
  });

  test('should store the request IP, user id, and a timestamp', () => {
    const userId = createUser('alice', FAKE_HASH);
    const logId = insertAuthLog('::ffff:127.0.0.1', userId);

    const row = db.prepare('SELECT * FROM auth_logs WHERE id = ?').get(logId);
    expect(row).toMatchObject({ id: logId, request_ip: '::ffff:127.0.0.1', user_id: userId });
    expect(row.request_timestamp).toMatch(SQLITE_TIMESTAMP);
    expect(Math.abs(sqliteTimeToMs(row.request_timestamp) - Date.now())).toBeLessThan(60_000);
  });

  test('should store user_id as NULL for unknown users', () => {
    const logId = insertAuthLog('127.0.0.1', null);

    const row = db.prepare('SELECT user_id FROM auth_logs WHERE id = ?').get(logId);
    expect(row.user_id).toBeNull();
  });

  test('should store user_id as NULL when no user id is passed', () => {
    const logId = insertAuthLog('127.0.0.1');

    const row = db.prepare('SELECT user_id FROM auth_logs WHERE id = ?').get(logId);
    expect(row.user_id).toBeNull();
  });

  test('should store SQL injection attempts in the IP as plain data', () => {
    const malicious = "1.2.3.4'); DROP TABLE auth_logs; --";
    const logId = insertAuthLog(malicious, null);

    const row = db.prepare('SELECT request_ip FROM auth_logs WHERE id = ?').get(logId);
    expect(row.request_ip).toBe(malicious);
  });
});
