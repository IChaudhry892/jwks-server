/**
 * Unit tests for rateLimiter.js: the per-IP sliding-window limit, the 429
 * response, custom options, reset(), and independence between limiters.
 *
 * The middleware is called directly with fake req/res/next objects, and
 * Date.now() is mocked so the time window can be tested without real waiting.
 */

const { createRateLimiter } = require('../rateLimiter');

/** @type {number} The fake current time (ms) returned by Date.now(). */
let currentTime;

beforeEach(() => {
  currentTime = 1_000_000;
  jest.spyOn(Date, 'now').mockImplementation(() => currentTime);
});

afterEach(() => {
  Date.now.mockRestore();
});

/**
 * Builds a minimal Express-like response that records what the middleware does.
 *
 * @returns {{statusCode: number|null, headers: Object, body: any, set: Function, status: Function, json: Function}}
 */
function createFakeResponse() {
  return {
    statusCode: null,
    headers: {},
    body: undefined,
    set(name, value) {
      this.headers[name] = value;
      return this;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    },
  };
}

/**
 * Sends one fake request from an IP through the limiter.
 *
 * @param {Function} limiter - Middleware returned by createRateLimiter().
 * @param {string} [ip='1.2.3.4'] - The request's IP address.
 * @returns {{allowed: boolean, res: Object}} Whether next() was called, and the fake response.
 */
function hit(limiter, ip = '1.2.3.4') {
  const req = { ip };
  const res = createFakeResponse();
  const next = jest.fn();

  limiter(req, res, next);
  return { allowed: next.mock.calls.length === 1, res };
}

/**
 * Sends several requests from the same IP and returns how many were allowed.
 *
 * @param {Function} limiter - Middleware returned by createRateLimiter().
 * @param {number} count - How many requests to send.
 * @param {string} [ip] - The requests' IP address.
 * @returns {number} The number of requests that reached next().
 */
function hitMany(limiter, count, ip) {
  let allowed = 0;
  for (let i = 0; i < count; i++) {
    if (hit(limiter, ip).allowed) {
      allowed++;
    }
  }
  return allowed;
}

describe('createRateLimiter() defaults', () => {
  test('should allow 10 requests per second by default', () => {
    const limiter = createRateLimiter();

    expect(hitMany(limiter, 10)).toBe(10);
    expect(hit(limiter).allowed).toBe(false);
  });

  test('should return a middleware function with a reset() method', () => {
    const limiter = createRateLimiter();

    expect(typeof limiter).toBe('function');
    expect(typeof limiter.reset).toBe('function');
  });
});

describe('limiting requests', () => {
  test('should call next() and not touch the response for allowed requests', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    const { allowed, res } = hit(limiter);

    expect(allowed).toBe(true);
    expect(res.statusCode).toBeNull();
  });

  test('should reject the 11th request in the same second', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiter, 10);

    const { allowed } = hit(limiter);
    expect(allowed).toBe(false);
  });

  test('should respond with 429, a Retry-After header, and an error message', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiter, 10);

    const { res } = hit(limiter);
    expect(res.statusCode).toBe(429);
    expect(res.headers['Retry-After']).toBe('1');
    expect(res.body).toEqual({ error: 'Too Many Requests.' });
  });

  test('should keep rejecting until the window passes', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiter, 10);

    expect(hitMany(limiter, 5)).toBe(0);
  });

  test('should honor a custom limit', () => {
    const limiter = createRateLimiter({ limit: 3, windowMs: 1000 });

    expect(hitMany(limiter, 5)).toBe(3);
  });

  test('should round Retry-After up to whole seconds for a custom window', () => {
    const limiter = createRateLimiter({ limit: 1, windowMs: 2500 });
    hit(limiter);

    expect(hit(limiter).res.headers['Retry-After']).toBe('3');
  });
});

describe('time window', () => {
  test('should still reject at 999 ms and allow again at exactly 1000 ms', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiter, 10);

    currentTime += 999;
    expect(hit(limiter).allowed).toBe(false);

    currentTime += 1;
    expect(hit(limiter).allowed).toBe(true);
  });

  test('should allow a full new batch once the window has passed', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiter, 10);

    currentTime += 1000;
    expect(hitMany(limiter, 10)).toBe(10);
    expect(hit(limiter).allowed).toBe(false);
  });

  test('should slide: only requests older than the window stop counting', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });

    hitMany(limiter, 5); // at t = 0
    currentTime += 500;
    hitMany(limiter, 5); // at t = 500, now at the limit

    // At t = 1000, the five requests from t = 0 have left the window, but the five from t = 500 haven't
    currentTime += 500;
    expect(hitMany(limiter, 10)).toBe(5);
  });

  test('should not count rejected requests toward the limit', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiter, 10); // at t = 0

    currentTime += 500;
    hitMany(limiter, 20); // all rejected at t = 500

    // If the rejected requests had been recorded, these would still be blocked
    currentTime += 500;
    expect(hitMany(limiter, 10)).toBe(10);
  });
});

describe('per-IP limits', () => {
  test('should track each IP separately', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiter, 10, '1.1.1.1');

    expect(hit(limiter, '1.1.1.1').allowed).toBe(false);
    expect(hitMany(limiter, 10, '2.2.2.2')).toBe(10);
  });

  test('should fall back to req.socket.remoteAddress when req.ip is missing', () => {
    const limiter = createRateLimiter({ limit: 1, windowMs: 1000 });
    const req = { socket: { remoteAddress: '9.9.9.9' } };
    const next = jest.fn();

    limiter(req, createFakeResponse(), next);
    const res = createFakeResponse();
    limiter(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(res.statusCode).toBe(429);
    // A different socket address still gets its own limit
    expect(hit(limiter, '8.8.8.8').allowed).toBe(true);
  });
});

describe('reset()', () => {
  test('should clear all recorded requests', () => {
    const limiter = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiter, 10, '1.1.1.1');
    hitMany(limiter, 10, '2.2.2.2');

    limiter.reset();

    expect(hitMany(limiter, 10, '1.1.1.1')).toBe(10);
    expect(hitMany(limiter, 10, '2.2.2.2')).toBe(10);
  });

  test('should only reset its own limiter', () => {
    const limiterA = createRateLimiter({ limit: 10, windowMs: 1000 });
    const limiterB = createRateLimiter({ limit: 10, windowMs: 1000 });
    hitMany(limiterA, 10);
    hitMany(limiterB, 10);

    limiterA.reset();

    expect(hit(limiterA).allowed).toBe(true);
    expect(hit(limiterB).allowed).toBe(false);
  });
});
