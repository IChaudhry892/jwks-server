# JWKS Server

A RESTful JSON Web Key Set (JWKS) server that serves public keys for verifying JSON Web Tokens (JWTs). Built for CSCE 3550 - Foundations of Cybersecurity.

Project 1 implemented the basic JWKS server with keys held in memory. Project 2 extended it with SQLite-backed storage, so private keys persist to disk across server restarts, with every database query parameterized to prevent SQL injection. Project 3 adds security and user management: private keys are AES-encrypted in the database, users can register and receive a generated password that is stored as an Argon2 hash, every successful authentication request is logged, and `POST /auth` is rate-limited.

## Features

- RSA key pair generation with unique Key IDs (`kid`) and expiry timestamps
- SQLite-backed storage in `totally_not_my_privateKeys.db` that persists across restarts
- **AES-256-GCM encryption of private keys at rest**, using a key from the `NOT_MY_KEY` environment variable and a random IV for every key
- **User registration** (`POST /register`) that generates a UUIDv4 password and stores only its **Argon2id** hash
- **Authentication request logging**: each successful `POST /auth` is recorded in `auth_logs` with the request IP, timestamp, and user ID
- **Rate limiting** on `POST /auth`: at most 10 requests per second per IP, with `429 Too Many Requests` beyond that (rejected requests are not logged)
- Parameterized SQL queries (`?` placeholders) for every database operation to prevent SQL injection
- Automatic key setup on startup, ensuring at least one valid and one expired key exist without adding rows on every restart
- JWKS endpoint serving only unexpired public keys in standard JWK format, derived from the stored private keys
- Authentication endpoint issuing signed JWTs, with optional expired JWT support via the `expired` query parameter
- Mock authentication that accepts HTTP Basic auth or a JSON body (credentials are not validated)
- Proper RESTful HTTP method enforcement (405 Method Not Allowed, 404 Not Found)

## Tech Stack

- **Runtime:** Node.js
- **Framework:** Express.js v4
- **Database:** SQLite via better-sqlite3
- **JWT Library:** jsonwebtoken
- **Password Hashing:** argon2 (Argon2id)
- **Encryption:** Node's built-in `crypto` module (AES-256-GCM, SHA-256, UUIDv4)
- **Testing:** Jest + Supertest

## Prerequisites

- [Node.js](https://nodejs.org/) (v22 or higher, required by better-sqlite3)
- [npm](https://www.npmjs.com/) (included with Node.js)

No separate database server is needed. SQLite is serverless, and the database file is created automatically when the server starts.

## Getting Started

### Clone the Repository

```bash
git clone https://github.com/IChaudhry892/jwks-server.git
cd jwks-server
```

### Install Dependencies

```bash
npm install
```

better-sqlite3 and argon2 include prebuilt binaries for Windows, macOS, and Linux, so no compiler is needed. If installation fails with a `node-gyp` error asking for Visual Studio, install without running build scripts instead:

```bash
npm install --ignore-scripts
```

### Set the Encryption Key (`NOT_MY_KEY`)

The server encrypts private keys with a secret read from the `NOT_MY_KEY` environment variable. **Never commit this value.** The server won't start without it.

1. Generate a random secret:

   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```

2. Create a file named `.env` in the project root containing it:

   ```
   NOT_MY_KEY=<paste the generated value here>
   ```

`.env` is listed in `.gitignore`, so it won't be committed. Any length works: the server hashes `NOT_MY_KEY` with SHA-256 to get the 32-byte AES-256 key.

> **Important:** Keys in the database can only be decrypted with the `NOT_MY_KEY` that encrypted them. If you change `NOT_MY_KEY` (or have a `totally_not_my_privateKeys.db` left over from Project 2, which stored plaintext keys), delete `totally_not_my_privateKeys.db` and restart the server so it generates new keys.

### Run the Server

```bash
npm start
```

This runs `node --env-file=.env server.js`. The `--env-file` flag loads `NOT_MY_KEY` from `.env`; plain `node server.js` won't see it unless `NOT_MY_KEY` is already set in your shell.

The server will start on `http://localhost:8080`. On startup it creates (or opens) `totally_not_my_privateKeys.db` in the project directory.

## Database

All data is stored in a single SQLite file, `totally_not_my_privateKeys.db`, in the project root. It is generated at runtime and excluded from Git via `.gitignore`. All three tables use the schemas required by the assignment.

### `keys`

```sql
CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    exp INTEGER NOT NULL
)
```

| Column | Description |
|--------|-------------|
| `kid`  | Key ID, auto-assigned by SQLite. Sent as a string in JWT headers and JWKs. |
| `key`  | The RSA private key (PKCS#1 PEM), **AES-256-GCM encrypted**. |
| `exp`  | Expiry as a Unix timestamp in seconds. |

Each encrypted `key` value is stored as one blob: a random 12-byte IV, then the 16-byte GCM auth tag, then the ciphertext. The IV isn't secret, and storing it alongside the ciphertext keeps the required schema unchanged. Keys are encrypted when saved and decrypted when read, and decryption fails if the data was tampered with or the wrong `NOT_MY_KEY` is used.

The public keys aren't stored. The JWKS endpoint derives each public key (`n` and `e`) from its decrypted private key.

### `users`

```sql
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE,
    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
)
```

`password_hash` holds an encoded Argon2id hash (for example `$argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>`), which includes the algorithm, settings, and random salt. Plaintext passwords are never stored. `last_login` is updated when a registered user calls `POST /auth`.

Argon2id settings: time cost 3, memory cost 64 MiB, parallelism 1, 32-byte hash, 16-byte random salt.

### `auth_logs`

```sql
CREATE TABLE IF NOT EXISTS auth_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ip TEXT NOT NULL,
    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    user_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
);
```

One row is added for each successful `POST /auth` request. `user_id` is looked up from the username in the JSON body or HTTP Basic auth header, and is `NULL` if the username isn't registered or wasn't sent. Timestamps are in UTC.

## API Endpoints

| Method | Endpoint                    | Description                              |
|--------|-----------------------------|------------------------------------------|
| GET    | `/.well-known/jwks.json`    | Returns unexpired public keys in JWKS format |
| POST   | `/auth`                     | Returns a JWT signed with an unexpired key, and logs the request |
| POST   | `/auth?expired=true`        | Returns a JWT signed with an expired key (the `expired` parameter only needs to be present) |
| POST   | `/register`                 | Registers a user and returns a generated password |

The token's `exp` claim matches the expiry of the key that signed it.

### `POST /register`

Request body:

```json
{"username": "MyCoolUsername", "email": "MyCoolEmail@example.com"}
```

`email` is optional. Responses:

| Status | Body | When |
|--------|------|------|
| `201 Created` | `{"password": "<UUIDv4>"}` | The user was registered. The password is shown only once. |
| `400 Bad Request` | `{"error": "Username is required."}` | `username` is missing, empty, or not a string. |
| `409 Conflict` | `{"error": "Username or email already exists."}` | The username or email is already registered. |

### Rate Limiting

`POST /auth` (including `?expired`) allows at most **10 requests per second per IP**, using a sliding time window. Requests over the limit receive `429 Too Many Requests` with a `Retry-After` header, never reach the handler, and are not logged to `auth_logs`. The other endpoints aren't rate-limited.

## Running the Test Client Against the Server

Ensure `gradebot.exe` is in the same directory as the `server.js` file.

**Project 1:**

```bash
./gradebot project-1 --port 8080 --run "node server.js"
```

**Project 2:**

```bash
./gradebot project-2 --port 8080 --code-dir . --database totally_not_my_privateKeys.db --run "node server.js"
```

**Project 3:**

```bash
./gradebot project-3 --port 8080 --code-dir . --database totally_not_my_privateKeys.db --run "npm start"
```

This will run the server and then run the test client against it. For Projects 2 and 3, the test client also checks the database file and the code. Project 3 uses `npm start` so the server loads `NOT_MY_KEY` from `.env`. The Project 1 and 2 commands now also need `NOT_MY_KEY`, so use `--run "npm start"` with them too.

## Running the Test Suite

Run the full test suite with coverage:

```bash
npm test
```

This will run Jest with the `--coverage` flag, displaying a coverage report in the terminal.

Tests use a temporary in-memory database (Jest sets `NODE_ENV=test`), so running them never modifies `totally_not_my_privateKeys.db`. `tests/setup.js` sets a throwaway `NOT_MY_KEY` before the tests run, so the real secret and `.env` aren't needed.

## Manual Testing Examples

You can interact with the server manually using tools like `curl`. Ensure the server is running (`npm start`) before trying these commands.

> **Note for Windows Users:** If you are using PowerShell, the `curl` command is often aliased to `Invoke-WebRequest`. You may need to use `curl.exe` instead of `curl` in the commands below for them to work properly. In Windows PowerShell 5.1, also escape the inner quotes of JSON bodies, e.g. `-d '{\"username\": \"userABC\"}'`.

**1. Fetch the JWKS (Valid Keys)**

```bash
curl http://localhost:8080/.well-known/jwks.json
```
*Expected Output: A JSON object containing an array of unexpired RSA public keys.*

**2. Issue a Valid JWT**

```bash
curl -X POST http://localhost:8080/auth
```
*Expected Output: A base64-encoded JWT string.*

**3. Issue an Expired JWT**

```bash
curl -X POST "http://localhost:8080/auth?expired=true"
```
*Expected Output: A base64-encoded JWT string signed with an expired key.*

**4. Issue a JWT with a JSON Body (as the test client does)**

```bash
curl -X POST http://localhost:8080/auth -H "Content-Type: application/json" -d '{"username": "userABC", "password": "password123"}'
```
*Expected Output: A base64-encoded JWT string. The credentials are accepted but not validated.*

**5. Register a User**

```bash
curl -X POST http://localhost:8080/register -H "Content-Type: application/json" -d '{"username": "testuser", "email": "test@example.com"}'
```
*Expected Output: `{"password":"<UUIDv4>"}` with status 201. Sending the same request again returns 409.*

**6. Trigger the Rate Limiter**

```bash
node -e "Promise.all(Array.from({length:15},()=>fetch('http://localhost:8080/auth',{method:'POST'}).then(r=>r.status))).then(console.log)"
```
*Expected Output: Ten `200` and five `429` statuses.*

**7. Inspect the Database**

```bash
node -e "const D=require('better-sqlite3');const db=new D('totally_not_my_privateKeys.db');console.log(db.prepare('SELECT * FROM auth_logs ORDER BY id DESC LIMIT 5').all(), db.prepare('SELECT id, username, password_hash FROM users').all())"
```
*Expected Output: The latest auth log rows (IP, UTC timestamp, user ID or null) and registered users with Argon2id hashes.*

### Verifying JWTs

You can take the JWT strings output from the `/auth` endpoints and paste them into the debugger at [jwt.io](https://jwt.io/) to decode the header and payload. You'll be able to verify that the `kid` (Key ID) matches one of the keys from the JWKS endpoint and check if the `exp` (expiration time) is in the past or future.

## Project Structure

```
jwks-server/
├── server.js                       # Express server: JWKS, auth, and register endpoints; auth logging
├── keyManager.js                   # RSA key generation, startup key setup, and JWK conversion
├── database.js                     # SQLite connection, schemas, and parameterized queries
├── encryption.js                   # AES-256-GCM encryption of private keys using NOT_MY_KEY
├── rateLimiter.js                  # Per-IP sliding-window rate limiter middleware
├── .env                            # NOT_MY_KEY secret (created locally, never committed)
├── totally_not_my_privateKeys.db   # SQLite database (generated at runtime, not committed)
├── tests/
│   ├── setup.js                    # Sets a throwaway NOT_MY_KEY for tests
│   ├── server.test.js              # Endpoint, registration, logging, and rate limit tests (supertest)
│   ├── keyManager.test.js          # Key generation and JWK conversion tests
│   ├── database.test.js            # Schema, query, encryption-at-rest, and SQL injection tests
│   ├── encryption.test.js          # AES-256-GCM encryption tests
│   └── rateLimiter.test.js         # Rate limiter unit tests
├── screenshots/                    # Test client and test suite screenshots
├── package.json
└── README.md
```

## Screenshots

### Project 1

#### Test Client Results
![Project 1 Test Client Results](screenshots/test-client-results.png)

#### Test Suite Results
![Project 1 Test Suite Results](screenshots/test-suite-results.png)

### Project 2

#### Test Client Results
![Project 2 Test Client Results](screenshots/project2-test-client-results.png)

#### Test Suite Results
![Project 2 Test Suite Results](screenshots/project2-test-suite-results.png)

### Project 3

#### Test Client Results
![Project 3 Test Client Results](screenshots/project3-test-client-results.png)

#### Test Suite Results
![Project 3 Test Suite Results](screenshots/project3-test-suite-results.png)
