'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

function loadOrCreateMasterSecret(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const keyFile = path.join(dataDir, '.master.key');
  if (process.env.ADIDAS_MASTER_KEY) {
    return crypto.createHash('sha256').update(process.env.ADIDAS_MASTER_KEY).digest();
  }
  if (fs.existsSync(keyFile)) {
    const hex = fs.readFileSync(keyFile, 'utf8').trim();
    if (/^[0-9a-f]{64}$/i.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }
  const fresh = crypto.randomBytes(32);
  fs.writeFileSync(keyFile, fresh.toString('hex'), { mode: 0o600 });
  return fresh;
}

function createConfig(overrides = {}) {
  const rootDir = overrides.rootDir || path.resolve(__dirname, '..');
  const dataDir = overrides.dataDir || path.join(rootDir, 'data');
  const backupDir = overrides.backupDir || path.join(rootDir, 'backups');
  const publicDir = overrides.publicDir || path.join(rootDir, 'public');

  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(backupDir, { recursive: true });

  const masterKey = overrides.masterKey || loadOrCreateMasterSecret(dataDir);
  const piiKey = crypto.hkdfSync('sha256', masterKey, Buffer.from('adidas-pii-salt'), Buffer.from('pii-aes-256-gcm'), 32);
  const backupKey = crypto.hkdfSync('sha256', masterKey, Buffer.from('adidas-backup-salt'), Buffer.from('backup-aes-256-gcm'), 32);
  const sessionSecret = crypto.hkdfSync('sha256', masterKey, Buffer.from('adidas-session-salt'), Buffer.from('session-hmac'), 32);

  return {
    port: Number(overrides.port ?? process.env.PORT ?? 3456),
    host: overrides.host || '127.0.0.1',
    trustProxyHeader: Boolean(overrides.trustProxyHeader),
    rootDir,
    dataDir,
    backupDir,
    publicDir,
    dbPath: overrides.dbPath || path.join(dataDir, 'adidas_store_v2.db'),
    piiKey: Buffer.from(piiKey),
    backupKey: Buffer.from(backupKey),
    sessionSecret: Buffer.from(sessionSecret),
    sessionTtlMs: overrides.sessionTtlMs ?? 1000 * 60 * 60 * 8, // 8 hours
    backupIntervalMs: overrides.backupIntervalMs ?? 1000 * 60 * 15, // auto backup every 15m
    maxBackupsRetained: overrides.maxBackupsRetained ?? 15,
    thresholds: {
      failedLoginsWindowMs: overrides.thresholds?.failedLoginsWindowMs ?? overrides.failedLoginsWindowMs ?? 1000 * 60 * 5,
      failedLoginsAlertAt: overrides.thresholds?.failedLoginsAlertAt ?? overrides.failedLoginsAlertAt ?? 3,
      failedLoginsLockAt: overrides.thresholds?.failedLoginsLockAt ?? overrides.failedLoginsLockAt ?? 5,
      rateLimitWindowMs: overrides.thresholds?.rateLimitWindowMs ?? overrides.rateLimitWindowMs ?? 1000 * 60,
      rateLimitMaxRequests: overrides.thresholds?.rateLimitMaxRequests ?? overrides.rateLimitMaxRequests ?? 120,
      exfiltrationWindowMs: overrides.thresholds?.exfiltrationWindowMs ?? overrides.exfiltrationWindowMs ?? 1000 * 30,
      exfiltrationMaxReads: overrides.thresholds?.exfiltrationMaxReads ?? overrides.exfiltrationMaxReads ?? 20,
      highValueOrderThresholdIdr: overrides.thresholds?.highValueOrderThresholdIdr ?? overrides.highValueOrderThresholdIdr ?? 25000000
    },
    alertWebhookUrl: overrides.alertWebhookUrl || process.env.ALERT_WEBHOOK_URL || ''
  };
}

module.exports = { createConfig };
