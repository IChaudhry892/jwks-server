/**
 * @module rateLimiter
 * @description Per-IP, sliding-window rate limiter middleware for Express.
 * The server uses it on POST /auth to allow at most 10 requests per second per IP.
 * Requests over the limit get 429 Too Many Requests (RFC 6585) and never reach
 * the route handler, so they aren't processed or logged.
 *
 * Request timestamps are kept in memory, so limits reset when the server restarts.
 */

/**
 * Express middleware returned by createRateLimiter(), with a reset() method attached.
 *
 * @typedef {Function} RateLimiterMiddleware
 * @property {function(): void} reset - Forgets all recorded requests (used by tests).
 */

/**
 * Creates a rate limiter that allows at most `limit` requests per IP within any
 * `windowMs` period (sliding window log). Each request's timestamp is recorded per IP;
 * timestamps older than the window are discarded on the next request from that IP.
 * Rejected requests are not recorded, so they don't extend the block.
 *
 * Each call creates an independent limiter with its own request history.
 *
 * @param {Object} [options] - Limiter settings.
 * @param {number} [options.limit=10] - Maximum requests allowed per IP within the window.
 * @param {number} [options.windowMs=1000] - Window length in milliseconds.
 * @returns {RateLimiterMiddleware} The middleware, to use as app.post('/auth', limiter, handler).
 */
function createRateLimiter({ limit = 10, windowMs = 1000 } = {}) {
  /** @type {Map<string, number[]>} Recent request timestamps (ms), keyed by client IP. */
  const hits = new Map();

  /**
   * Calls next() if the client's IP is under the limit; otherwise responds with
   * 429 and a Retry-After header (the window length, rounded up to whole seconds).
   *
   * @param {import('express').Request} req - The incoming request.
   * @param {import('express').Response} res - The response, used only when rejecting.
   * @param {import('express').NextFunction} next - Passes the request on to the route handler.
   * @returns {void}
   */
  function middleware(req, res, next) {
    const now = Date.now();
    const ip = req.ip || req.socket.remoteAddress;
    const recentHits = (hits.get(ip) || []).filter(timestamp => now - timestamp < windowMs);
    if (recentHits.length >= limit) {
      hits.set(ip, recentHits);
      res.set('Retry-After', Math.ceil(windowMs / 1000).toString());
      return res.status(429).json({ error: 'Too Many Requests.' });
    }
    recentHits.push(now);
    hits.set(ip, recentHits);
    next();
  }

  // Lets tests start each case with an empty limiter
  middleware.reset = () => hits.clear();

  return middleware;
}

module.exports = { createRateLimiter };
