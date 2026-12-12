'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');

const { createConfig } = require('./config');
const { createDatabaseManager } = require('./db');
const { createBackupEngine } = require('./backup');
const { createAnomalyEngine } = require('./anomaly');
const { createWaf } = require('./waf');
const {
  hashPassword,
  verifyPassword,
  encryptText,
  decryptText,
  hmacHex,
  signSessionToken,
  maskPhone,
  maskAddress
} = require('./crypto');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp'
};

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(body);
}

function readBody(req, maxBytes = 1024 * 128) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

function createApp(configOverrides = {}) {
  const config = createConfig({
    host: process.env.HOST || '0.0.0.0',
    ...configOverrides
  });
  const dbManager = createDatabaseManager(config);
  const anomalyEngine = createAnomalyEngine({ dbManager, config });
  const backupEngine = createBackupEngine({
    dbManager,
    config,
    getAnomalyEngine: () => anomalyEngine
  });
  const waf = createWaf({ dbManager, config, anomalyEngine });

  function parseJsonSafe(raw) {
    if (!raw) return {};
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return null;
    }
  }

  function createSessionCookie(sessionId, ttlMs) {
    const signed = signSessionToken(sessionId, config.sessionSecret);
    const maxAgeSec = Math.floor(ttlMs / 1000);
    const secureFlag = process.env.NODE_ENV === 'production' ? '; Secure' : '';
    return `adidas_sid=${encodeURIComponent(signed)}; HttpOnly; Path=/; SameSite=Strict${secureFlag}; Max-Age=${maxAgeSec}`;
  }

  function clearSessionCookie() {
    const secureFlag = process.env.NODE_ENV === 'production' ? '; Secure' : '';
    return `adidas_sid=; HttpOnly; Path=/; SameSite=Strict${secureFlag}; Max-Age=0`;
  }

  function requireAuth(req, res, session, ip) {
    if (!session) {
      anomalyEngine.recordPrivilegeEscalation({
        ip,
        userId: null,
        role: 'anonymous',
        path: req.url
      });
      sendJson(res, 401, { error: 'Autentikasi diperlukan' });
      return false;
    }
    return true;
  }

  function requireRole(req, res, session, ip, allowedRoles) {
    if (!requireAuth(req, res, session, ip)) return false;
    if (!allowedRoles.includes(session.user.role)) {
      anomalyEngine.recordPrivilegeEscalation({
        ip,
        userId: session.user.id,
        role: session.user.role,
        path: req.url
      });
      sendJson(res, 403, { error: 'Akses ditolak: hak akses tidak mencukupi' });
      return false;
    }
    return true;
  }

  function requireCsrfIfAuthed(req, res, session, ip) {
    if (!waf.verifyCsrf(req, session)) {
      anomalyEngine.raiseAlert({
        severity: 'HIGH',
        category: 'CSRF_VALIDATION_FAILED',
        title: 'Token CSRF Tidak Valid',
        description: `Permintaan ${req.method} ${req.url} gagal validasi CSRF dari IP ${ip}.`,
        sourceIp: ip,
        userId: session ? session.user.id : null,
        targetPath: req.url
      });
      sendJson(res, 403, { error: 'CSRF token tidak valid atau hilang' });
      return false;
    }
    return true;
  }

  async function handleRequest(req, res) {
    waf.applySecurityHeaders(res);
    const ip = waf.getClientIp(req);
    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;
    const method = req.method.toUpperCase();

    // 1. Check IP Blocklist
    const blocked = anomalyEngine.isIpBlocked(ip);
    if (blocked && pathname.startsWith('/api/')) {
      return sendJson(res, 403, {
        error: 'IP Anda diblokir sementara oleh sistem keamanan Adidas Guard',
        reason: blocked.reason
      });
    }

    // 2. Global API Rate Limiting
    if (pathname.startsWith('/api/') && !waf.checkRateLimit(ip)) {
      anomalyEngine.raiseAlert({
        severity: 'HIGH',
        category: 'RATE_LIMIT_ABUSE',
        title: 'Lonjakan Traffic / Rate Limit Terlampaui',
        description: `IP ${ip} melebihi batas permintaan API (${config.thresholds.rateLimitMaxRequests}/menit).`,
        sourceIp: ip,
        targetPath: pathname
      });
      return sendJson(res, 429, { error: 'Terlalu banyak permintaan. Coba lagi nanti.' });
    }

    // 3. Static frontend routes
    if (!pathname.startsWith('/api/')) {
      return serveStatic(pathname, res);
    }

    // 4. Resolve session for authenticated endpoints
    const session = waf.resolveSession(req, ip);

    // 5. Read body for state-changing requests & run WAF payload inspection
    let rawBody = '';
    if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
      try {
        rawBody = await readBody(req);
      } catch (err) {
        if (err.message === 'PAYLOAD_TOO_LARGE') {
          return sendJson(res, 413, { error: 'Payload melebihi batas maksimum' });
        }
        return sendJson(res, 400, { error: 'Gagal membaca request body' });
      }
    }

    const inspection = anomalyEngine.inspectPayload({
      ip,
      userId: session ? session.user.id : null,
      path: pathname,
      method,
      queryString: parsedUrl.search,
      bodyText: rawBody
    });
    if (inspection.blocked) {
      return sendJson(res, 403, {
        error: 'Permintaan diblokir oleh WAF karena terdeteksi pola serangan berbahaya',
        signature: inspection.signature
      });
    }

    const db = dbManager.getDb();

    // --- API ROUTING ---

    if (method === 'GET' && pathname === '/api/health') {
      const backupCount = db.prepare("SELECT COUNT(*) AS cnt FROM backups WHERE status IN ('VALID','RESTORED')").get().cnt;
      const openAlerts = db.prepare("SELECT COUNT(*) AS cnt FROM security_alerts WHERE status = 'OPEN'").get().cnt;
      return sendJson(res, 200, {
        status: 'SECURE',
        encryption: 'AES-256-GCM + scrypt + HMAC-SHA256',
        validBackups: backupCount,
        openAlerts
      });
    }

    // Products catalog
    if (method === 'GET' && pathname === '/api/products') {
      anomalyEngine.recordReadActivity({
        ip,
        userId: session ? session.user.id : null,
        path: pathname
      });

      const category = parsedUrl.searchParams.get('category') || '';
      const q = (parsedUrl.searchParams.get('q') || '').trim().toLowerCase();
      const sort = parsedUrl.searchParams.get('sort') || 'featured';

      let sql = 'SELECT * FROM products WHERE 1=1';
      const params = [];
      if (category && category !== 'ALL') {
        sql += ' AND category = ?';
        params.push(category);
      }
      if (q) {
        sql += ' AND (LOWER(name) LIKE ? OR LOWER(category) LIKE ? OR LOWER(colorway) LIKE ? OR LOWER(sku) LIKE ?)';
        const like = `%${q}%`;
        params.push(like, like, like, like);
      }
      if (sort === 'price_asc') sql += ' ORDER BY price_idr ASC';
      else if (sort === 'price_desc') sql += ' ORDER BY price_idr DESC';
      else sql += ' ORDER BY created_at ASC, name ASC';

      const rows = db.prepare(sql).all(...params).map((p) => ({
        ...p,
        sizes: JSON.parse(p.sizes_json)
      }));
      return sendJson(res, 200, { products: rows });
    }

    // Auth: Register (customer only)
    if (method === 'POST' && pathname === '/api/auth/register') {
      const body = parseJsonSafe(rawBody);
      if (!body) return sendJson(res, 400, { error: 'Format JSON tidak valid' });

      const name = String(body.name || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      const phone = String(body.phone || '').trim();
      const address = String(body.address || '').trim();

      if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return sendJson(res, 400, { error: 'Nama dan email valid wajib diisi' });
      }
      if (password.length < 8) {
        return sendJson(res, 400, { error: 'Password minimal 8 karakter' });
      }
      const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
      if (existing) {
        return sendJson(res, 409, { error: 'Email sudah terdaftar' });
      }

      const userId = crypto.randomUUID();
      const now = Date.now();
      db.prepare(`
        INSERT INTO users (id, email, name, role, password_hash, phone_enc, address_enc, created_at)
        VALUES (?, ?, ?, 'customer', ?, ?, ?, ?)
      `).run(
        userId,
        email,
        name,
        hashPassword(password),
        encryptText(phone || '-', config.piiKey),
        encryptText(address || '-', config.piiKey),
        now
      );

      anomalyEngine.logAudit({
        actorUserId: userId,
        actorRole: 'customer',
        action: 'USER_REGISTERED',
        resource: email,
        ip,
        outcome: 'SUCCESS'
      });

      return sendJson(res, 201, {
        message: 'Akun berhasil dibuat dengan enkripsi AES-256-GCM & scrypt',
        user: { id: userId, name, email, role: 'customer' }
      });
    }

    // Auth: Login
    if (method === 'POST' && pathname === '/api/auth/login') {
      const body = parseJsonSafe(rawBody);
      if (!body) return sendJson(res, 400, { error: 'Format JSON tidak valid' });

      const email = String(body.email || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!email || !password) {
        return sendJson(res, 400, { error: 'Email dan password wajib diisi' });
      }

      const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      if (user && user.locked_until && user.locked_until > Date.now()) {
        anomalyEngine.recordFailedLogin({ ip, email, userId: user.id });
        return sendJson(res, 423, {
          error: 'Akun terkunci sementara karena terlalu banyak percobaan login gagal'
        });
      }

      if (!user || !verifyPassword(password, user.password_hash)) {
        anomalyEngine.recordFailedLogin({ ip, email, userId: user ? user.id : null });
        anomalyEngine.logAudit({
          actorUserId: user ? user.id : null,
          actorRole: user ? user.role : 'unknown',
          action: 'LOGIN_FAILED',
          resource: email,
          ip,
          outcome: 'FAILED'
        });
        return sendJson(res, 401, { error: 'Email atau password salah' });
      }

      anomalyEngine.clearFailedLogin(ip, email, user.id);

      const sessionId = crypto.randomUUID();
      const csrfToken = crypto.randomBytes(24).toString('hex');
      const now = Date.now();
      const expiresAt = now + config.sessionTtlMs;
      const ua = String(req.headers['user-agent'] || 'unknown').slice(0, 200);

      db.prepare(`
        INSERT INTO sessions (id, user_id, csrf_token, ip_address, user_agent, expires_at, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `).run(sessionId, user.id, csrfToken, ip, ua, expiresAt, now);

      anomalyEngine.logAudit({
        actorUserId: user.id,
        actorRole: user.role,
        action: 'LOGIN_SUCCESS',
        resource: email,
        ip,
        outcome: 'SUCCESS'
      });

      res.setHeader('Set-Cookie', createSessionCookie(sessionId, config.sessionTtlMs));
      return sendJson(res, 200, {
        csrfToken,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
          phone: decryptText(user.phone_enc, config.piiKey),
          address: decryptText(user.address_enc, config.piiKey)
        }
      });
    }

    // Auth: Me
    if (method === 'GET' && pathname === '/api/auth/me') {
      if (!session) {
        return sendJson(res, 200, { authenticated: false, user: null });
      }
      const user = db.prepare('SELECT id, email, name, role, phone_enc, address_enc FROM users WHERE id = ?').get(session.user.id);
      if (!user) {
        return sendJson(res, 200, { authenticated: false, user: null });
      }
      let unreadAlerts = 0;
      if (user.role === 'admin' || user.role === 'manager') {
        unreadAlerts = db.prepare(`
          SELECT COUNT(DISTINCT alert_id) AS cnt
          FROM alert_deliveries
          WHERE recipient_user_id = ? AND read_at IS NULL
        `).get(user.id).cnt;
      }
      return sendJson(res, 200, {
        authenticated: true,
        csrfToken: session.csrfToken,
        unreadAlerts,
        user: {
          id: user.id,
          name: user.name,
          email: user.email,
          role: user.role,
          phone: decryptText(user.phone_enc, config.piiKey),
          address: decryptText(user.address_enc, config.piiKey)
        }
      });
    }

    // Auth: Logout
    if (method === 'POST' && pathname === '/api/auth/logout') {
      if (session) {
        if (!requireCsrfIfAuthed(req, res, session, ip)) return;
        db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ?').run(session.sessionId);
        anomalyEngine.logAudit({
          actorUserId: session.user.id,
          actorRole: session.user.role,
          action: 'LOGOUT',
          resource: session.user.email,
          ip,
          outcome: 'SUCCESS'
        });
      }
      res.setHeader('Set-Cookie', clearSessionCookie());
      return sendJson(res, 200, { message: 'Logout berhasil' });
    }

    // Orders: Create checkout order
    if (method === 'POST' && pathname === '/api/orders') {
      if (!requireAuth(req, res, session, ip)) return;
      if (!requireCsrfIfAuthed(req, res, session, ip)) return;

      const body = parseJsonSafe(rawBody);
      if (!body || !Array.isArray(body.items) || body.items.length === 0) {
        return sendJson(res, 400, { error: 'Keranjang belanja kosong' });
      }

      const shippingName = String(body.shippingName || session.user.name).trim();
      const shippingPhone = String(body.shippingPhone || '').trim();
      const shippingAddress = String(body.shippingAddress || '').trim();
      const paymentMethod = String(body.paymentMethod || 'VIRTUAL_ACCOUNT').trim();
      const paymentLast4 = String(body.paymentLast4 || '8842').replace(/\D/g, '').slice(-4).padStart(4, '0');
      const promoCode = String(body.promoCode || '').trim().toUpperCase();

      if (!shippingName || !shippingPhone || !shippingAddress) {
        return sendJson(res, 400, { error: 'Nama, nomor HP, dan alamat pengiriman wajib diisi' });
      }

      // Compute subtotal strictly from database prices
      let subtotalIdr = 0;
      let totalItems = 0;
      const resolvedItems = [];

      db.exec('BEGIN IMMEDIATE');
      try {
        for (const item of body.items) {
          const qty = Number(item.qty);
          if (!Number.isInteger(qty) || qty < 1 || qty > 50) {
            throw new Error('Kuantitas item tidak valid (1-50)');
          }
          const product = db.prepare('SELECT * FROM products WHERE id = ?').get(String(item.productId || ''));
          if (!product) {
            throw new Error('Produk tidak ditemukan');
          }
          if (product.stock < qty) {
            throw new Error(`Stok ${product.name} tidak mencukupi (tersisa ${product.stock})`);
          }
          const size = String(item.size || '');
          const allowedSizes = JSON.parse(product.sizes_json);
          if (!allowedSizes.includes(size)) {
            throw new Error(`Ukuran ${size} tidak tersedia untuk ${product.name}`);
          }

          db.prepare('UPDATE products SET stock = stock - ? WHERE id = ?').run(qty, product.id);
          const lineTotal = product.price_idr * qty;
          subtotalIdr += lineTotal;
          totalItems += qty;
          resolvedItems.push({
            productId: product.id,
            sku: product.sku,
            name: product.name,
            size,
            qty,
            unitPriceIdr: product.price_idr,
            lineTotalIdr: lineTotal
          });
        }

        const discountIdr = promoCode === 'ADIDAS10' ? Math.round(subtotalIdr * 0.1) : 0;
        const totalIdr = Math.max(0, subtotalIdr - discountIdr);
        const orderId = crypto.randomUUID();
        const orderCode = `ADI-${new Date().toISOString().slice(2, 10).replace(/-/g, '')}-${orderId.slice(0, 6).toUpperCase()}`;
        const now = Date.now();
        const integrityHmac = hmacHex(`${orderId}|${orderCode}|${session.user.id}|${totalIdr}`, config.sessionSecret);

        db.prepare(`
          INSERT INTO orders (
            id, order_code, user_id, items_json, subtotal_idr, discount_idr, total_idr,
            shipping_name_enc, shipping_phone_enc, shipping_address_enc,
            payment_method, payment_last4, status, integrity_hmac, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'CONFIRMED', ?, ?)
        `).run(
          orderId,
          orderCode,
          session.user.id,
          JSON.stringify(resolvedItems),
          subtotalIdr,
          discountIdr,
          totalIdr,
          encryptText(shippingName, config.piiKey),
          encryptText(shippingPhone, config.piiKey),
          encryptText(shippingAddress, config.piiKey),
          paymentMethod,
          paymentLast4,
          integrityHmac,
          now
        );

        db.exec('COMMIT');

        anomalyEngine.logAudit({
          actorUserId: session.user.id,
          actorRole: session.user.role,
          action: 'ORDER_CREATED',
          resource: orderCode,
          ip,
          outcome: 'SUCCESS',
          details: { totalIdr, totalItems }
        });

        anomalyEngine.recordOrderAnomaly({
          ip,
          userId: session.user.id,
          totalIdr,
          totalItems,
          orderCode
        });

        return sendJson(res, 201, {
          order: {
            id: orderId,
            orderCode,
            items: resolvedItems,
            subtotalIdr,
            discountIdr,
            totalIdr,
            paymentMethod,
            paymentLast4,
            status: 'CONFIRMED',
            createdAt: now
          }
        });
      } catch (err) {
        db.exec('ROLLBACK');
        return sendJson(res, 400, { error: err.message });
      }
    }

    // Orders: List
    if (method === 'GET' && pathname === '/api/orders') {
      if (!requireAuth(req, res, session, ip)) return;

      const isPrivileged = session.user.role === 'admin' || session.user.role === 'manager';
      const rows = isPrivileged
        ? db.prepare(`
            SELECT o.*, u.email AS customer_email, u.name AS customer_name
            FROM orders o
            JOIN users u ON u.id = o.user_id
            ORDER BY o.created_at DESC LIMIT 100
          `).all()
        : db.prepare(`
            SELECT o.*, u.email AS customer_email, u.name AS customer_name
            FROM orders o
            JOIN users u ON u.id = o.user_id
            WHERE o.user_id = ?
            ORDER BY o.created_at DESC LIMIT 50
          `).all(session.user.id);

      const orders = rows.map((o) => {
        const expectedHmac = hmacHex(`${o.id}|${o.order_code}|${o.user_id}|${o.total_idr}`, config.sessionSecret);
        const integrityValid = expectedHmac === o.integrity_hmac;
        const phoneDec = decryptText(o.shipping_phone_enc, config.piiKey);
        const addrDec = decryptText(o.shipping_address_enc, config.piiKey);
        const nameDec = decryptText(o.shipping_name_enc, config.piiKey);

        return {
          id: o.id,
          orderCode: o.order_code,
          customerEmail: o.customer_email,
          customerName: o.customer_name,
          items: JSON.parse(o.items_json),
          subtotalIdr: o.subtotal_idr,
          discountIdr: o.discount_idr,
          totalIdr: o.total_idr,
          shippingName: o.user_id === session.user.id ? nameDec : `${nameDec.slice(0, 2)}***`,
          shippingPhone: o.user_id === session.user.id ? phoneDec : maskPhone(phoneDec),
          shippingAddress: o.user_id === session.user.id ? addrDec : maskAddress(addrDec),
          paymentMethod: o.payment_method,
          paymentLast4: o.payment_last4,
          status: o.status,
          integrityValid,
          createdAt: o.created_at
        };
      });

      return sendJson(res, 200, { orders });
    }

    // --- ADMIN & MANAGER: ANOMALY ALERTS ---
    if (method === 'GET' && pathname === '/api/alerts/stream') {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive'
      });
      res.write(`event: connected\ndata: ${JSON.stringify({ role: session.user.role, userId: session.user.id })}\n\n`);
      const remove = anomalyEngine.addSseClient({
        res,
        userId: session.user.id,
        role: session.user.role
      });
      const keepAlive = setInterval(() => {
        try {
          res.write(': ping\n\n');
        } catch {
          clearInterval(keepAlive);
          remove();
        }
      }, 20000);
      req.on('close', () => {
        clearInterval(keepAlive);
        remove();
      });
      return;
    }

    if (method === 'GET' && pathname === '/api/alerts') {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      const status = parsedUrl.searchParams.get('status') || '';
      const severity = parsedUrl.searchParams.get('severity') || '';
      const alerts = anomalyEngine.listAlerts({ status, severity });
      return sendJson(res, 200, { alerts });
    }

    const alertPatchMatch = pathname.match(/^\/api\/alerts\/([^/]+)$/);
    if (method === 'PATCH' && alertPatchMatch) {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      if (!requireCsrfIfAuthed(req, res, session, ip)) return;

      const body = parseJsonSafe(rawBody);
      if (!body || !['ACKNOWLEDGED', 'RESOLVED'].includes(body.status)) {
        return sendJson(res, 400, { error: 'Status harus ACKNOWLEDGED atau RESOLVED' });
      }
      const updated = anomalyEngine.updateAlertStatus(alertPatchMatch[1], body.status, {
        id: session.user.id,
        role: session.user.role,
        ip
      });
      if (!updated) return sendJson(res, 404, { error: 'Alert tidak ditemukan' });
      return sendJson(res, 200, { alert: updated });
    }

    if (method === 'POST' && pathname === '/api/alerts/simulate') {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      if (!requireCsrfIfAuthed(req, res, session, ip)) return;

      const body = parseJsonSafe(rawBody);
      const scenario = String(body?.scenario || 'SQLI_PROBE');
      let result;
      if (scenario === 'BRUTE_FORCE') {
        result = anomalyEngine.raiseAlert({
          severity: 'CRITICAL',
          category: 'BRUTE_FORCE_LOGIN',
          title: '[SIMULASI] Serangan Brute-Force Terdeteksi',
          description: 'Simulasi 5 percobaan login gagal ke akun admin dari IP eksternal 203.0.113.45.',
          sourceIp: '203.0.113.45',
          userId: session.user.id,
          targetPath: '/api/auth/login',
          evidence: { simulatedBy: session.user.email, attempts: 5 }
        });
      } else if (scenario === 'EXFILTRATION') {
        result = anomalyEngine.raiseAlert({
          severity: 'HIGH',
          category: 'MASS_DATA_EXFILTRATION',
          title: '[SIMULASI] Indikasi Pencurian Data Massal',
          description: 'Simulasi pembacaan masif endpoint katalog/order dalam waktu singkat dari IP 198.51.100.77.',
          sourceIp: '198.51.100.77',
          userId: session.user.id,
          targetPath: '/api/orders',
          evidence: { simulatedBy: session.user.email, readBurst: 35 }
        });
      } else {
        result = anomalyEngine.raiseAlert({
          severity: 'CRITICAL',
          category: 'SQLI_XSS_PROBE',
          title: '[SIMULASI] Percobaan SQL Injection Dicegat WAF',
          description: 'Simulasi payload `UNION SELECT password_hash FROM users` dicegat oleh Adidas Guard WAF.',
          sourceIp: '192.0.2.99',
          userId: session.user.id,
          targetPath: '/api/products?q=UNION+SELECT',
          evidence: { simulatedBy: session.user.email, signature: 'SQL_INJECTION' }
        });
      }
      return sendJson(res, 201, result);
    }

    // --- ADMIN & MANAGER: SECURITY OVERVIEW & IP BLOCKING ---
    if (method === 'GET' && pathname === '/api/security/overview') {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;

      const totalUsers = db.prepare('SELECT COUNT(*) AS cnt FROM users').get().cnt;
      const encryptedPiiUsers = db.prepare("SELECT COUNT(*) AS cnt FROM users WHERE phone_enc LIKE 'v1:%'").get().cnt;
      const totalOrders = db.prepare('SELECT COUNT(*) AS cnt FROM orders').get().cnt;
      const openAlerts = db.prepare("SELECT COUNT(*) AS cnt FROM security_alerts WHERE status = 'OPEN'").get().cnt;
      const criticalAlerts = db.prepare("SELECT COUNT(*) AS cnt FROM security_alerts WHERE severity = 'CRITICAL' AND status != 'RESOLVED'").get().cnt;
      const activeSessions = db.prepare('SELECT COUNT(*) AS cnt FROM sessions WHERE revoked = 0 AND expires_at > ?').get(Date.now()).cnt;
      const blockedIps = db.prepare('SELECT * FROM ip_blocklist ORDER BY created_at DESC').all();
      const recentAudits = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 30').all();
      const lastBackup = db.prepare('SELECT * FROM backups ORDER BY created_at DESC LIMIT 1').get();

      return sendJson(res, 200, {
        posture: {
          encryptionAtRest: 'AES-256-GCM (HKDF-SHA256)',
          passwordHashing: 'scrypt (per-user 16B salt)',
          transportGuards: 'CSP + SameSite=Strict + CSRF + WAF',
          totalUsers,
          encryptedPiiUsers,
          totalOrders,
          openAlerts,
          criticalAlerts,
          activeSessions,
          lastBackup
        },
        blockedIps,
        recentAudits: recentAudits.map((a) => ({
          ...a,
          details: a.details_json ? JSON.parse(a.details_json) : null
        }))
      });
    }

    if (method === 'POST' && pathname === '/api/security/block-ip') {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      if (!requireCsrfIfAuthed(req, res, session, ip)) return;

      const body = parseJsonSafe(rawBody);
      const targetIp = String(body?.ipAddress || '').trim();
      const reason = String(body?.reason || 'Diblokir manual oleh Admin/Manager').trim();
      if (!targetIp || targetIp === '127.0.0.1') {
        return sendJson(res, 400, { error: 'Masukkan IP target yang valid (bukan localhost 127.0.0.1)' });
      }
      anomalyEngine.blockIp(targetIp, reason, session.user.id);
      return sendJson(res, 201, { message: `IP ${targetIp} berhasil diblokir` });
    }

    if (method === 'POST' && pathname === '/api/security/unblock-ip') {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      if (!requireCsrfIfAuthed(req, res, session, ip)) return;

      const body = parseJsonSafe(rawBody);
      const targetIp = String(body?.ipAddress || '').trim();
      if (!targetIp) return sendJson(res, 400, { error: 'ipAddress wajib diisi' });
      anomalyEngine.unblockIp(targetIp, { id: session.user.id, role: session.user.role, ip });
      return sendJson(res, 200, { message: `Blokir IP ${targetIp} dibuka` });
    }

    // --- ADMIN & MANAGER: ENCRYPTED BACKUPS ---
    if (method === 'GET' && pathname === '/api/backups') {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      return sendJson(res, 200, { backups: backupEngine.listBackups() });
    }

    if (method === 'POST' && pathname === '/api/backups') {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      if (!requireCsrfIfAuthed(req, res, session, ip)) return;

      const body = parseJsonSafe(rawBody);
      const notes = String(body?.notes || 'Manual encrypted backup').slice(0, 200);
      const backup = backupEngine.createEncryptedBackup({
        triggerType: 'MANUAL',
        createdBy: session.user.email,
        notes
      });
      anomalyEngine.logAudit({
        actorUserId: session.user.id,
        actorRole: session.user.role,
        action: 'BACKUP_CREATED',
        resource: backup.filename,
        ip,
        outcome: 'SUCCESS'
      });
      return sendJson(res, 201, { backup });
    }

    const backupVerifyMatch = pathname.match(/^\/api\/backups\/([^/]+)\/verify$/);
    if (method === 'POST' && backupVerifyMatch) {
      if (!requireRole(req, res, session, ip, ['admin', 'manager'])) return;
      if (!requireCsrfIfAuthed(req, res, session, ip)) return;

      try {
        const result = backupEngine.verifyBackup(backupVerifyMatch[1], { id: session.user.id, ip });
        anomalyEngine.logAudit({
          actorUserId: session.user.id,
          actorRole: session.user.role,
          action: 'BACKUP_VERIFIED',
          resource: result.record.filename,
          ip,
          outcome: result.valid ? 'VALID' : 'TAMPERED'
        });
        return sendJson(res, 200, result);
      } catch (err) {
        return sendJson(res, 404, { error: err.message });
      }
    }

    const backupRestoreMatch = pathname.match(/^\/api\/backups\/([^/]+)\/restore$/);
    if (method === 'POST' && backupRestoreMatch) {
      // Strictly admin-only for destructive DB restore
      if (!requireRole(req, res, session, ip, ['admin'])) return;
      if (!requireCsrfIfAuthed(req, res, session, ip)) return;

      try {
        const result = backupEngine.restoreBackup(backupRestoreMatch[1], { id: session.user.id, ip });
        anomalyEngine.logAudit({
          actorUserId: session.user.id,
          actorRole: session.user.role,
          action: 'BACKUP_RESTORED',
          resource: result.restoredFrom.filename,
          ip,
          outcome: 'SUCCESS'
        });
        return sendJson(res, 200, result);
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    return sendJson(res, 404, { error: 'Endpoint API tidak ditemukan' });
  }

  function serveStatic(pathname, res) {
    const cleanPath = pathname === '/' ? '/index.html' : pathname;
    const resolved = path.resolve(config.publicDir, `.${cleanPath}`);
    if (!resolved.startsWith(path.resolve(config.publicDir))) {
      res.statusCode = 403;
      return res.end('Forbidden');
    }
    if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
      res.statusCode = 404;
      return res.end('Not Found');
    }
    const ext = path.extname(resolved).toLowerCase();
    res.setHeader('Content-Type', MIME_TYPES[ext] || 'application/octet-stream');
    fs.createReadStream(resolved).pipe(res);
  }

  const server = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      console.error('[ServerError]', err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'Internal Server Error' });
      }
    });
  });

  function start({ startBackupScheduler = true } = {}) {
    if (startBackupScheduler) {
      backupEngine.startScheduler();
    } else {
      backupEngine.ensureInitialBackup();
    }
    return new Promise((resolve) => {
      server.listen(config.port, config.host, () => {
        const addr = server.address();
        resolve({ port: addr.port, host: addr.address });
      });
    });
  }

  function stop() {
    backupEngine.stopScheduler();
    return new Promise((resolve) => {
      server.close(() => {
        dbManager.close();
        resolve();
      });
    });
  }

  return {
    config,
    dbManager,
    anomalyEngine,
    backupEngine,
    server,
    start,
    stop
  };
}

if (require.main === module) {
  const app = createApp();
  app.start().then(({ host, port }) => {
    console.log(`Adidas Secure Store running at http://${host}:${port}`);
  });
}

module.exports = { createApp };
