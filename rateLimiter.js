function createRateLimiter({ limit = 10, windowMs = 1000 } = {}) {
  const hits = new Map();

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

  middleware.reset = () => hits.clear();

  return middleware;
}

module.exports = { createRateLimiter };