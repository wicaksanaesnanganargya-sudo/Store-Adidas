'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createApp } = require('../src/server');

async function createTestServer(extraConfig = {}) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'adidas-test-'));
  const app = createApp({
    port: 0,
    host: '127.0.0.1',
    rootDir: tmpRoot,
    dataDir: path.join(tmpRoot, 'data'),
    backupDir: path.join(tmpRoot, 'backups'),
    publicDir: path.resolve(__dirname, '..', 'public'),
    trustProxyHeader: true,
    thresholds: {
      failedLoginsWindowMs: 60_000,
      failedLoginsAlertAt: 3,
      failedLoginsLockAt: 5,
      rateLimitWindowMs: 60_000,
      rateLimitMaxRequests: 500,
      exfiltrationWindowMs: 30_000,
      exfiltrationMaxReads: 50,
      highValueOrderThresholdIdr: 10_000_000
    },
    ...extraConfig
  });
  const addr = await app.start({ startBackupScheduler: false });
  const baseUrl = `http://${addr.host}:${addr.port}`;
  return {
    app,
    baseUrl,
    tmpRoot,
    async cleanup() {
      await app.stop();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  };
}

async function loginAs(baseUrl, email, password, { ip = '10.10.1.5', ua = 'TestAgent/1.0' } = {}) {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Forwarded-For': ip,
      'User-Agent': ua
    },
    body: JSON.stringify({ email, password })
  });
  const data = await res.json();
  const cookie = res.headers.get('set-cookie')?.split(';')[0] || '';
  return { status: res.status, data, cookie };
}

function assertDeliveredToAdminAndManager(alert) {
  const roles = new Set((alert.deliveries || []).map((d) => d.recipient_role));
  assert.ok(roles.has('admin'), 'Alert must be delivered to admin');
  assert.ok(roles.has('manager'), 'Alert must be delivered to manager');
}

test('Security headers, AES-256-GCM PII encryption at rest, and scrypt hashing', async () => {
  const ctx = await createTestServer();
  try {
    const res = await fetch(`${ctx.baseUrl}/api/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(res.headers.get('content-security-policy').includes("default-src 'self'"));

    const reg = await fetch(`${ctx.baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '10.10.2.1' },
      body: JSON.stringify({
        name: 'Andi Wijaya',
        email: 'andi@example.com',
        password: 'StrongPass#2026',
        phone: '+6281999888777',
        address: 'Jl. Rahasia Negara No. 99'
      })
    });
    assert.equal(reg.status, 201);

    const db = ctx.app.dbManager.getDb();
    const rawRow = db.prepare('SELECT password_hash, phone_enc, address_enc FROM users WHERE email = ?').get('andi@example.com');
    assert.ok(rawRow.password_hash.startsWith('scrypt$'));
    assert.ok(rawRow.phone_enc.startsWith('v1:'));
    assert.ok(rawRow.address_enc.startsWith('v1:'));
    assert.ok(!rawRow.phone_enc.includes('81999888777'));
    assert.ok(!rawRow.address_enc.includes('Rahasia'));
  } finally {
    await ctx.cleanup();
  }
});

test('WAF blocks SQLi/XSS probes and alerts both Admin and Manager', async () => {
  const ctx = await createTestServer();
  try {
    const probeRes = await fetch(`${ctx.baseUrl}/api/products?q=${encodeURIComponent("' OR 1=1 UNION SELECT password_hash FROM users --")}`, {
      headers: { 'X-Forwarded-For': '203.0.113.10' }
    });
    assert.equal(probeRes.status, 403);

    const adminLogin = await loginAs(ctx.baseUrl, 'admin@adidas-secure.id', 'Admin#Adidas2026!', { ip: '10.0.0.1' });
    const managerLogin = await loginAs(ctx.baseUrl, 'manager@adidas-secure.id', 'Manager#Adidas2026!', { ip: '10.0.0.2' });

    const adminAlertsRes = await fetch(`${ctx.baseUrl}/api/alerts`, {
      headers: { Cookie: adminLogin.cookie, 'X-Forwarded-For': '10.0.0.1', 'User-Agent': 'TestAgent/1.0' }
    });
    const managerAlertsRes = await fetch(`${ctx.baseUrl}/api/alerts`, {
      headers: { Cookie: managerLogin.cookie, 'X-Forwarded-For': '10.0.0.2', 'User-Agent': 'TestAgent/1.0' }
    });
    assert.equal(adminAlertsRes.status, 200);
    assert.equal(managerAlertsRes.status, 200);

    const adminAlerts = (await adminAlertsRes.json()).alerts;
    const sqliAlert = adminAlerts.find((a) => a.category === 'SQLI_XSS_PROBE');
    assert.ok(sqliAlert, 'SQLI_XSS_PROBE alert should exist');
    assert.equal(sqliAlert.severity, 'CRITICAL');
    assertDeliveredToAdminAndManager(sqliAlert);
  } finally {
    await ctx.cleanup();
  }
});

test('Brute-force login triggers alert to Admin & Manager, locks account, and blocks attacker IP', async () => {
  const ctx = await createTestServer();
  try {
    const attackerIp = '198.51.100.44';
    for (let i = 0; i < 5; i += 1) {
      const res = await loginAs(ctx.baseUrl, 'customer@adidas-secure.id', 'WrongPass123!', { ip: attackerIp });
      assert.equal(res.status, 401);
    }

    // 6th attempt from same IP is blocked by IP blocklist
    const blockedRes = await loginAs(ctx.baseUrl, 'customer@adidas-secure.id', 'Customer#Adidas2026!', { ip: attackerIp });
    assert.equal(blockedRes.status, 403);

    const adminLogin = await loginAs(ctx.baseUrl, 'admin@adidas-secure.id', 'Admin#Adidas2026!', { ip: '10.0.0.3' });
    const alerts = (await (await fetch(`${ctx.baseUrl}/api/alerts`, {
      headers: { Cookie: adminLogin.cookie, 'X-Forwarded-For': '10.0.0.3', 'User-Agent': 'TestAgent/1.0' }
    })).json()).alerts;

    const bf = alerts.find((a) => a.category === 'BRUTE_FORCE_LOGIN' && a.severity === 'CRITICAL');
    assert.ok(bf, 'CRITICAL BRUTE_FORCE_LOGIN alert should be raised');
    assertDeliveredToAdminAndManager(bf);
  } finally {
    await ctx.cleanup();
  }
});

test('RBAC, CSRF, and Session Hijack anomalies alert Admin and Manager', async () => {
  const ctx = await createTestServer();
  try {
    const cust = await loginAs(ctx.baseUrl, 'customer@adidas-secure.id', 'Customer#Adidas2026!', { ip: '10.10.9.9', ua: 'LegitBrowser/1.0' });
    assert.equal(cust.status, 200);

    // Customer tries to access Admin/Manager backups -> 403 + PRIVILEGE_ESCALATION alert
    const privRes = await fetch(`${ctx.baseUrl}/api/backups`, {
      headers: { Cookie: cust.cookie, 'X-Forwarded-For': '10.10.9.9', 'User-Agent': 'LegitBrowser/1.0' }
    });
    assert.equal(privRes.status, 403);

    // Customer tries POST /api/orders without CSRF -> 403 + CSRF_VALIDATION_FAILED
    const noCsrf = await fetch(`${ctx.baseUrl}/api/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cust.cookie, 'X-Forwarded-For': '10.10.9.9', 'User-Agent': 'LegitBrowser/1.0' },
      body: JSON.stringify({ items: [] })
    });
    assert.equal(noCsrf.status, 403);

    // Session cookie reused with different User-Agent -> revoked + SESSION_HIJACK_ANOMALY
    const hijackRes = await fetch(`${ctx.baseUrl}/api/orders`, {
      headers: { Cookie: cust.cookie, 'X-Forwarded-For': '10.10.9.9', 'User-Agent': 'AttackerCurl/9.9' }
    });
    assert.equal(hijackRes.status, 401);

    const mgr = await loginAs(ctx.baseUrl, 'manager@adidas-secure.id', 'Manager#Adidas2026!', { ip: '10.0.0.5' });
    const alerts = (await (await fetch(`${ctx.baseUrl}/api/alerts`, {
      headers: { Cookie: mgr.cookie, 'X-Forwarded-For': '10.0.0.5', 'User-Agent': 'TestAgent/1.0' }
    })).json()).alerts;

    const privAlert = alerts.find((a) => a.category === 'PRIVILEGE_ESCALATION');
    const csrfAlert = alerts.find((a) => a.category === 'CSRF_VALIDATION_FAILED');
    const hijackAlert = alerts.find((a) => a.category === 'SESSION_HIJACK_ANOMALY');

    assert.ok(privAlert);
    assert.ok(csrfAlert);
    assert.ok(hijackAlert);
    assertDeliveredToAdminAndManager(privAlert);
    assertDeliveredToAdminAndManager(hijackAlert);
  } finally {
    await ctx.cleanup();
  }
});

test('Encrypted backup creation, verification, tamper alert, and DB restore', async () => {
  const ctx = await createTestServer();
  try {
    const admin = await loginAs(ctx.baseUrl, 'admin@adidas-secure.id', 'Admin#Adidas2026!', { ip: '10.0.0.8' });
    const manager = await loginAs(ctx.baseUrl, 'manager@adidas-secure.id', 'Manager#Adidas2026!', { ip: '10.0.0.9' });

    // Create manual encrypted backup
    const createRes = await fetch(`${ctx.baseUrl}/api/backups`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: admin.cookie,
        'X-CSRF-Token': admin.data.csrfToken,
        'X-Forwarded-For': '10.0.0.8',
        'User-Agent': 'TestAgent/1.0'
      },
      body: JSON.stringify({ notes: 'Pre-change snapshot' })
    });
    assert.equal(createRes.status, 201);
    const { backup } = await createRes.json();

    // Verify file on disk is AES-256-GCM encrypted (starts with ADIDASENC1 and not SQLite header)
    const backupFile = path.join(ctx.app.config.backupDir, backup.filename);
    const bytes = fs.readFileSync(backupFile);
    assert.equal(bytes.subarray(0, 10).toString('ascii'), 'ADIDASENC1');
    assert.ok(!bytes.toString('utf8').includes('Ultraboost'), 'Encrypted backup must not leak plaintext product names');

    // Mutate DB after backup
    const db = ctx.app.dbManager.getDb();
    db.prepare('UPDATE products SET stock = 999 WHERE sku = ?').run('ADI-UB-LGT-01');
    assert.equal(db.prepare('SELECT stock FROM products WHERE sku = ?').get('ADI-UB-LGT-01').stock, 999);

    // Manager is NOT allowed to perform destructive restore (403)
    const mgrRestore = await fetch(`${ctx.baseUrl}/api/backups/${backup.id}/restore`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: manager.cookie,
        'X-CSRF-Token': manager.data.csrfToken,
        'X-Forwarded-For': '10.0.0.9',
        'User-Agent': 'TestAgent/1.0'
      },
      body: '{}'
    });
    assert.equal(mgrRestore.status, 403);

    // Admin restores DB from encrypted backup
    const restoreRes = await fetch(`${ctx.baseUrl}/api/backups/${backup.id}/restore`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: admin.cookie,
        'X-CSRF-Token': admin.data.csrfToken,
        'X-Forwarded-For': '10.0.0.8',
        'User-Agent': 'TestAgent/1.0'
      },
      body: '{}'
    });
    assert.equal(restoreRes.status, 200);
    const restoredDb = ctx.app.dbManager.getDb();
    assert.equal(restoredDb.prepare('SELECT stock FROM products WHERE sku = ?').get('ADI-UB-LGT-01').stock, 24);

    // Tamper with a backup file and verify tamper alert goes to Admin & Manager
    const backupsList = ctx.app.backupEngine.listBackups();
    const target = backupsList[0];
    const targetFile = path.join(ctx.app.config.backupDir, target.filename);
    const tampered = fs.readFileSync(targetFile);
    tampered[tampered.length - 5] ^= 0xff;
    fs.writeFileSync(targetFile, tampered);

    const verifyRes = await fetch(`${ctx.baseUrl}/api/backups/${target.id}/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: admin.cookie,
        'X-CSRF-Token': admin.data.csrfToken,
        'X-Forwarded-For': '10.0.0.8',
        'User-Agent': 'TestAgent/1.0'
      },
      body: '{}'
    });
    const verifyData = await verifyRes.json();
    assert.equal(verifyData.valid, false);
    assert.equal(verifyData.record.status, 'TAMPERED');

    const alerts = ctx.app.anomalyEngine.listAlerts();
    const tamperAlert = alerts.find((a) => a.category === 'BACKUP_TAMPER_OR_FAILURE');
    assert.ok(tamperAlert);
    assert.equal(tamperAlert.severity, 'CRITICAL');
    assertDeliveredToAdminAndManager(tamperAlert);
  } finally {
    await ctx.cleanup();
  }
});

test('Checkout computes totals server-side, encrypts shipping PII, and alerts on high-value order spike', async () => {
  const ctx = await createTestServer();
  try {
    const cust = await loginAs(ctx.baseUrl, 'customer@adidas-secure.id', 'Customer#Adidas2026!', { ip: '10.10.3.3' });
    assert.equal(cust.status, 200);

    const prodRes = await fetch(`${ctx.baseUrl}/api/products?category=Football`, {
      headers: { 'X-Forwarded-For': '10.10.3.3' }
    });
    const { products } = await prodRes.json();
    const predator = products.find((p) => p.sku === 'ADI-PRD-ELT-04');
    assert.ok(predator);

    // Order 3 pairs (3 * 4,200,000 = 12,600,000 - 10% ADIDAS10 = 11,340,000 >= 10,000,000 threshold)
    const orderRes = await fetch(`${ctx.baseUrl}/api/orders`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cust.cookie,
        'X-CSRF-Token': cust.data.csrfToken,
        'X-Forwarded-For': '10.10.3.3',
        'User-Agent': 'TestAgent/1.0'
      },
      body: JSON.stringify({
        items: [{ productId: predator.id, size: '42', qty: 3 }],
        shippingName: 'Bima Santoso',
        shippingPhone: '+6281234567890',
        shippingAddress: 'Jl. Sudirman Kav 10, Jakarta',
        paymentMethod: 'QRIS_SECURE',
        paymentLast4: '1234',
        promoCode: 'ADIDAS10'
      })
    });
    assert.equal(orderRes.status, 201);
    const { order } = await orderRes.json();
    assert.equal(order.subtotalIdr, 12_600_000);
    assert.equal(order.discountIdr, 1_260_000);
    assert.equal(order.totalIdr, 11_340_000);

    // Verify encrypted shipping address in raw DB
    const db = ctx.app.dbManager.getDb();
    const rawOrder = db.prepare('SELECT shipping_address_enc, shipping_phone_enc FROM orders WHERE id = ?').get(order.id);
    assert.ok(rawOrder.shipping_address_enc.startsWith('v1:'));
    assert.ok(!rawOrder.shipping_address_enc.includes('Sudirman'));

    // Verify HIGH_VALUE_ORDER_SPIKE alert delivered to Admin and Manager
    const alerts = ctx.app.anomalyEngine.listAlerts();
    const spikeAlert = alerts.find((a) => a.category === 'HIGH_VALUE_ORDER_SPIKE');
    assert.ok(spikeAlert, 'High value order spike should raise an alert');
    assertDeliveredToAdminAndManager(spikeAlert);
  } finally {
    await ctx.cleanup();
  }
});
