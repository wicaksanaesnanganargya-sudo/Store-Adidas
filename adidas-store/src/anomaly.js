'use strict';

const crypto = require('node:crypto');

const ATTACK_SIGNATURES = [
  { name: 'SQL_INJECTION', regex: /(\bunion\b[\s\S]{0,20}\bselect\b|\bselect\b[\s\S]{0,20}\bfrom\b|\bdrop\b\s+\btable\b|\binsert\b\s+\binto\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|"\s*or\s*"?\d+"?\s*=\s*"?\d+|;\s*--\s*|\bsleep\s*\(|\bbenchmark\s*\()/i },
  { name: 'XSS_INJECTION', regex: /(<\s*script\b|javascript\s*:|on(error|load|click|mouseover)\s*=|<\s*iframe\b)/i },
  { name: 'PATH_TRAVERSAL', regex: /(\.\.[\/\\]|%2e%2e[\/\\]|\/etc\/passwd|c:\\windows|boot\.ini|\.master\.key)/i }
];

function createAnomalyEngine({ dbManager, config }) {
  const failedByIp = new Map();
  const failedByEmail = new Map();
  const readsByIp = new Map();
  const sseClients = new Set(); // { res, userId, role }

  function pruneWindow(arr, windowMs, now) {
    const cutoff = now - windowMs;
    while (arr.length > 0 && arr[0] < cutoff) {
      arr.shift();
    }
  }

  function addSseClient(client) {
    sseClients.add(client);
    return () => sseClients.delete(client);
  }

  function broadcastToPrivileged(eventName, payload) {
    const data = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of sseClients) {
      if (client.role === 'admin' || client.role === 'manager') {
        try {
          client.res.write(data);
        } catch {
          sseClients.delete(client);
        }
      }
    }
  }

  function logAudit({ actorUserId = null, actorRole = null, action, resource, ip = '127.0.0.1', outcome = 'SUCCESS', details = null }) {
    const db = dbManager.getDb();
    db.prepare(`
      INSERT INTO audit_logs (id, actor_user_id, actor_role, action, resource, ip_address, outcome, details_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      crypto.randomUUID(),
      actorUserId,
      actorRole,
      action,
      resource,
      ip,
      outcome,
      details ? JSON.stringify(details) : null,
      Date.now()
    );
  }

  function isIpBlocked(ip) {
    const db = dbManager.getDb();
    const row = db.prepare('SELECT * FROM ip_blocklist WHERE ip_address = ?').get(ip);
    if (!row) return null;
    if (row.expires_at && row.expires_at < Date.now()) {
      db.prepare('DELETE FROM ip_blocklist WHERE ip_address = ?').run(ip);
      return null;
    }
    return row;
  }

  function blockIp(ip, reason, blockedBy = 'anomaly-engine', durationMs = 1000 * 60 * 30) {
    const db = dbManager.getDb();
    const now = Date.now();
    const expiresAt = durationMs ? now + durationMs : null;
    db.prepare(`
      INSERT INTO ip_blocklist (ip_address, reason, blocked_by, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(ip_address) DO UPDATE SET
        reason = excluded.reason,
        blocked_by = excluded.blocked_by,
        expires_at = excluded.expires_at,
        created_at = excluded.created_at
    `).run(ip, reason, blockedBy, expiresAt, now);

    logAudit({
      actorUserId: blockedBy,
      actorRole: 'system',
      action: 'IP_BLOCKED',
      resource: ip,
      ip,
      outcome: 'BLOCKED',
      details: { reason, expiresAt }
    });
  }

  function unblockIp(ip, actor = { id: 'admin', role: 'admin', ip: '127.0.0.1' }) {
    const db = dbManager.getDb();
    db.prepare('DELETE FROM ip_blocklist WHERE ip_address = ?').run(ip);
    logAudit({
      actorUserId: actor.id,
      actorRole: actor.role,
      action: 'IP_UNBLOCKED',
      resource: ip,
      ip: actor.ip,
      outcome: 'SUCCESS'
    });
  }

  function raiseAlert({
    severity = 'HIGH',
    category,
    title,
    description,
    sourceIp = '127.0.0.1',
    userId = null,
    targetPath = null,
    evidence = null
  }) {
    const db = dbManager.getDb();
    const now = Date.now();
    const alertId = crypto.randomUUID();
    const alertCode = `ALT-${new Date(now).toISOString().slice(2, 10).replace(/-/g, '')}-${alertId.slice(0, 6).toUpperCase()}`;

    db.prepare(`
      INSERT INTO security_alerts (
        id, alert_code, severity, category, title, description,
        source_ip, user_id, target_path, evidence_json, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
    `).run(
      alertId,
      alertCode,
      severity,
      category,
      title,
      description,
      sourceIp,
      userId,
      targetPath,
      evidence ? JSON.stringify(evidence) : null,
      now,
      now
    );

    // Notify BOTH Admin and Manager recipients
    const recipients = db.prepare(`
      SELECT id, email, name, role FROM users
      WHERE role IN ('admin', 'manager')
    `).all();

    const insertDelivery = db.prepare(`
      INSERT INTO alert_deliveries (
        id, alert_id, recipient_user_id, recipient_role, recipient_email,
        channel, delivery_status, delivered_at
      ) VALUES (?, ?, ?, ?, ?, ?, 'DELIVERED', ?)
    `);

    const deliveries = [];
    for (const r of recipients) {
      const sseId = crypto.randomUUID();
      insertDelivery.run(sseId, alertId, r.id, r.role, r.email, 'IN_APP_SSE', now);
      const emailId = crypto.randomUUID();
      insertDelivery.run(emailId, alertId, r.id, r.role, r.email, 'EMAIL_QUEUE', now);
      deliveries.push({
        recipientUserId: r.id,
        recipientRole: r.role,
        recipientEmail: r.email,
        channels: ['IN_APP_SSE', 'EMAIL_QUEUE']
      });
    }

    if (config.alertWebhookUrl) {
      for (const r of recipients) {
        insertDelivery.run(crypto.randomUUID(), alertId, r.id, r.role, r.email, 'WEBHOOK', now);
      }
      dispatchWebhookAsync(config.alertWebhookUrl, {
        alertId,
        alertCode,
        severity,
        category,
        title,
        description,
        sourceIp,
        targetPath,
        recipients: recipients.map((r) => ({ role: r.role, email: r.email })),
        createdAt: now
      });
    }

    const alertRecord = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(alertId);

    logAudit({
      actorUserId: userId,
      actorRole: 'anomaly-detector',
      action: 'ANOMALY_ALERT_RAISED',
      resource: alertCode,
      ip: sourceIp,
      outcome: severity,
      details: {
        category,
        notifiedRoles: [...new Set(recipients.map((r) => r.role))],
        notifiedCount: recipients.length
      }
    });

    broadcastToPrivileged('security_alert', {
      alert: alertRecord,
      deliveries
    });

    return { alert: alertRecord, deliveries };
  }

  function dispatchWebhookAsync(url, body) {
    try {
      fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      }).catch(() => {});
    } catch {
      // ignore non-fatal webhook errors
    }
  }

  function recordFailedLogin({ ip, email, userId = null }) {
    const db = dbManager.getDb();
    const now = Date.now();
    const { failedLoginsWindowMs, failedLoginsAlertAt, failedLoginsLockAt } = config.thresholds;

    const ipList = failedByIp.get(ip) || [];
    ipList.push(now);
    pruneWindow(ipList, failedLoginsWindowMs, now);
    failedByIp.set(ip, ipList);

    const emailKey = String(email || '').toLowerCase();
    const emailList = failedByEmail.get(emailKey) || [];
    emailList.push(now);
    pruneWindow(emailList, failedLoginsWindowMs, now);
    failedByEmail.set(emailKey, emailList);

    if (userId) {
      const user = db.prepare('SELECT id, failed_attempts FROM users WHERE id = ?').get(userId);
      if (user) {
        const nextAttempts = user.failed_attempts + 1;
        const lockedUntil = nextAttempts >= failedLoginsLockAt ? now + 1000 * 60 * 15 : null;
        db.prepare('UPDATE users SET failed_attempts = ?, locked_until = COALESCE(?, locked_until) WHERE id = ?')
          .run(nextAttempts, lockedUntil, userId);
      }
    }

    const count = Math.max(ipList.length, emailList.length);
    if (count >= failedLoginsLockAt) {
      blockIp(ip, `Brute-force login terdeteksi (${count} percobaan gagal)`, 'anomaly-engine');
      return raiseAlert({
        severity: 'CRITICAL',
        category: 'BRUTE_FORCE_LOGIN',
        title: 'Serangan Brute-Force Login Diblokir',
        description: `Terdeteksi ${count} percobaan login gagal beruntun ke akun ${emailKey} dari IP ${ip}. IP diblokir dan akun dikunci sementara.`,
        sourceIp: ip,
        userId,
        targetPath: '/api/auth/login',
        evidence: { email: emailKey, ipAttempts: ipList.length, emailAttempts: emailList.length }
      });
    }

    if (count >= failedLoginsAlertAt) {
      return raiseAlert({
        severity: 'HIGH',
        category: 'BRUTE_FORCE_LOGIN',
        title: 'Anomali Percobaan Login Gagal Berulang',
        description: `Terdeteksi ${count} percobaan login gagal ke akun ${emailKey} dari IP ${ip} dalam ${Math.round(failedLoginsWindowMs / 60000)} menit.`,
        sourceIp: ip,
        userId,
        targetPath: '/api/auth/login',
        evidence: { email: emailKey, ipAttempts: ipList.length, emailAttempts: emailList.length }
      });
    }

    return null;
  }

  function clearFailedLogin(ip, email, userId) {
    failedByIp.delete(ip);
    failedByEmail.delete(String(email || '').toLowerCase());
    if (userId) {
      dbManager.getDb().prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(userId);
    }
  }

  function safeDecode(str) {
    if (!str) return '';
    let out = String(str);
    for (let i = 0; i < 2; i += 1) {
      try {
        const dec = decodeURIComponent(out.replace(/\+/g, ' '));
        if (dec === out) break;
        out = dec;
      } catch {
        break;
      }
    }
    return out;
  }

  function inspectPayload({ ip, userId = null, path = '/', method = 'GET', queryString = '', bodyText = '' }) {
    const decodedQuery = safeDecode(queryString);
    const decodedPath = safeDecode(path);
    const combined = `${path}\n${decodedPath}\n${queryString}\n${decodedQuery}\n${bodyText}`;
    for (const sig of ATTACK_SIGNATURES) {
      const match = combined.match(sig.regex);
      if (match) {
        const alertResult = raiseAlert({
          severity: 'CRITICAL',
          category: 'SQLI_XSS_PROBE',
          title: `Percobaan Serangan ${sig.name} Dicegat WAF`,
          description: `Payload mencurigakan (${sig.name}) terdeteksi pada ${method} ${path} dari IP ${ip}. Permintaan langsung diblokir.`,
          sourceIp: ip,
          userId,
          targetPath: path,
          evidence: { signature: sig.name, matchedSnippet: match[0].slice(0, 120), method }
        });
        return { blocked: true, signature: sig.name, alertResult };
      }
    }
    return { blocked: false };
  }

  function recordPrivilegeEscalation({ ip, userId = null, role = 'anonymous', path }) {
    return raiseAlert({
      severity: 'HIGH',
      category: 'PRIVILEGE_ESCALATION',
      title: 'Percobaan Akses Ilegal / Eskalasi Hak Akses',
      description: `Aktor dengan role "${role}" dari IP ${ip} mencoba mengakses endpoint terproteksi ${path}.`,
      sourceIp: ip,
      userId,
      targetPath: path,
      evidence: { actorRole: role, attemptedPath: path }
    });
  }

  function recordSessionAnomaly({ ip, expectedIp, userId, userAgent, expectedUa, path }) {
    return raiseAlert({
      severity: 'CRITICAL',
      category: 'SESSION_HIJACK_ANOMALY',
      title: 'Anomali Pembajakan Sesi Terdeteksi',
      description: `Token sesi user ${userId} dipakai dari fingerprint berbeda (IP ${ip} vs ${expectedIp}). Sesi otomatis dicabut.`,
      sourceIp: ip,
      userId,
      targetPath: path,
      evidence: { expectedIp, actualIp: ip, expectedUa, actualUa: userAgent }
    });
  }

  function recordOrderAnomaly({ ip, userId, totalIdr, totalItems, orderCode }) {
    if (totalIdr >= config.thresholds.highValueOrderThresholdIdr || totalItems >= 15) {
      return raiseAlert({
        severity: 'HIGH',
        category: 'HIGH_VALUE_ORDER_SPIKE',
        title: 'Anomali Transaksi Nilai/Kuantitas Tinggi',
        description: `Order ${orderCode} senilai Rp ${totalIdr.toLocaleString('id-ID')} (${totalItems} item) melebihi ambang batas normal. Perlu verifikasi Manager/Admin.`,
        sourceIp: ip,
        userId,
        targetPath: '/api/orders',
        evidence: { orderCode, totalIdr, totalItems }
      });
    }
    return null;
  }

  function recordReadActivity({ ip, userId = null, path }) {
    const now = Date.now();
    const { exfiltrationWindowMs, exfiltrationMaxReads } = config.thresholds;
    const list = readsByIp.get(ip) || [];
    list.push(now);
    pruneWindow(list, exfiltrationWindowMs, now);
    readsByIp.set(ip, list);

    if (list.length === exfiltrationMaxReads) {
      return raiseAlert({
        severity: 'HIGH',
        category: 'MASS_DATA_EXFILTRATION',
        title: 'Indikasi Scraping / Eksfiltrasi Data Massal',
        description: `IP ${ip} melakukan ${list.length} permintaan pembacaan data dalam ${Math.round(exfiltrationWindowMs / 1000)} detik pada ${path}.`,
        sourceIp: ip,
        userId,
        targetPath: path,
        evidence: { requestsInWindow: list.length, windowSeconds: Math.round(exfiltrationWindowMs / 1000) }
      });
    }
    return null;
  }

  function listAlerts({ status = '', severity = '', limit = 100 } = {}) {
    const db = dbManager.getDb();
    let sql = 'SELECT * FROM security_alerts WHERE 1=1';
    const params = [];
    if (status) {
      sql += ' AND status = ?';
      params.push(status);
    }
    if (severity) {
      sql += ' AND severity = ?';
      params.push(severity);
    }
    sql += ' ORDER BY created_at DESC LIMIT ?';
    params.push(limit);
    const alerts = db.prepare(sql).all(...params);

    const deliveryStmt = db.prepare(`
      SELECT recipient_user_id, recipient_role, recipient_email, channel, delivery_status, delivered_at, read_at
      FROM alert_deliveries WHERE alert_id = ?
    `);

    return alerts.map((a) => ({
      ...a,
      evidence: a.evidence_json ? JSON.parse(a.evidence_json) : null,
      deliveries: deliveryStmt.all(a.id)
    }));
  }

  function updateAlertStatus(alertId, status, actor) {
    const db = dbManager.getDb();
    const now = Date.now();
    const existing = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(alertId);
    if (!existing) return null;

    if (status === 'ACKNOWLEDGED') {
      db.prepare('UPDATE security_alerts SET status = ?, acknowledged_by = ?, updated_at = ? WHERE id = ?')
        .run('ACKNOWLEDGED', actor.id, now, alertId);
    } else if (status === 'RESOLVED') {
      db.prepare('UPDATE security_alerts SET status = ?, resolved_by = ?, updated_at = ? WHERE id = ?')
        .run('RESOLVED', actor.id, now, alertId);
    }
    db.prepare('UPDATE alert_deliveries SET read_at = COALESCE(read_at, ?) WHERE alert_id = ? AND recipient_user_id = ?')
      .run(now, alertId, actor.id);

    logAudit({
      actorUserId: actor.id,
      actorRole: actor.role,
      action: `ALERT_${status}`,
      resource: existing.alert_code,
      ip: actor.ip,
      outcome: 'SUCCESS'
    });

    const updated = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(alertId);
    broadcastToPrivileged('alert_updated', { alert: updated });
    return updated;
  }

  return {
    addSseClient,
    broadcastToPrivileged,
    logAudit,
    isIpBlocked,
    blockIp,
    unblockIp,
    raiseAlert,
    recordFailedLogin,
    clearFailedLogin,
    inspectPayload,
    recordPrivilegeEscalation,
    recordSessionAnomaly,
    recordOrderAnomaly,
    recordReadActivity,
    listAlerts,
    updateAlertStatus
  };
}

module.exports = { createAnomalyEngine };
