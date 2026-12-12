'use strict';

const crypto = require('node:crypto');
const { verifySessionToken } = require('./crypto');

function normalizeIp(raw) {
  if (!raw) return '127.0.0.1';
  let ip = String(raw).split(',')[0].trim();
  if (ip === '::1' || ip === '::ffff:127.0.0.1') return '127.0.0.1';
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function getClientIp(req, config) {
  if (process.env.RAILWAY_ENVIRONMENT && req.headers['x-real-ip']) {
    return normalizeIp(req.headers['x-real-ip']);
  }
  if (config.trustProxyHeader && req.headers['x-forwarded-for']) {
    return normalizeIp(req.headers['x-forwarded-for']);
  }
  return normalizeIp(req.socket?.remoteAddress);
}

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function applySecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  );
  res.setHeader('Cache-Control', 'no-store');
}

function createWaf({ dbManager, config, anomalyEngine }) {
  const rateBuckets = new Map();

  function checkRateLimit(ip) {
    const now = Date.now();
    const { rateLimitWindowMs, rateLimitMaxRequests } = config.thresholds;
    const list = rateBuckets.get(ip) || [];
    const cutoff = now - rateLimitWindowMs;
    while (list.length > 0 && list[0] < cutoff) list.shift();
    list.push(now);
    rateBuckets.set(ip, list);
    return list.length <= rateLimitMaxRequests;
  }

  function resolveSession(req, ip) {
    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies.adidas_sid;
    if (!rawToken) return null;

    const sessionId = verifySessionToken(rawToken, config.sessionSecret);
    if (!sessionId) return null;

    const db = dbManager.getDb();
    const row = db.prepare(`
      SELECT s.*, u.email, u.name, u.role
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.id = ?
    `).get(sessionId);

    if (!row || row.revoked || row.expires_at < Date.now()) {
      return null;
    }

    const ua = String(req.headers['user-agent'] || 'unknown').slice(0, 200);
    if (row.ip_address !== ip || row.user_agent !== ua) {
      db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ?').run(row.id);
      anomalyEngine.recordSessionAnomaly({
        ip,
        expectedIp: row.ip_address,
        userId: row.user_id,
        userAgent: ua,
        expectedUa: row.user_agent,
        path: req.url
      });
      return null;
    }

    return {
      sessionId: row.id,
      csrfToken: row.csrf_token,
      user: {
        id: row.user_id,
        email: row.email,
        name: row.name,
        role: row.role
      }
    };
  }

  function verifyCsrf(req, session) {
    const method = req.method.toUpperCase();
    if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
      return true;
    }
    if (!session) return false;
    const headerToken = String(req.headers['x-csrf-token'] || '');
    if (!headerToken || headerToken.length !== session.csrfToken.length) {
      return false;
    }
    try {
      return crypto.timingSafeEqual(Buffer.from(headerToken), Buffer.from(session.csrfToken));
    } catch {
      return false;
    }
  }

  return {
    getClientIp: (req) => getClientIp(req, config),
    applySecurityHeaders,
    checkRateLimit,
    resolveSession,
    verifyCsrf
  };
}

module.exports = { createWaf, parseCookies };
