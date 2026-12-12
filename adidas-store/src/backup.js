'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const { encryptBuffer, decryptBuffer, sha256Hex } = require('./crypto');

function formatStamp(ts) {
  const d = new Date(ts);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function createBackupEngine({ dbManager, config, getAnomalyEngine }) {
  let timer = null;

  function createEncryptedBackup({ triggerType = 'MANUAL', createdBy = 'system', notes = '' } = {}) {
    const db = dbManager.getDb();
    const now = Date.now();
    const id = crypto.randomUUID();
    const shortId = id.slice(0, 8);
    const filename = `adidas-backup-${formatStamp(now)}-${shortId}.abk.enc`;
    const tempDbPath = path.join(config.backupDir, `.tmp-${shortId}.db`);
    const finalPath = path.join(config.backupDir, filename);

    try {
      // Atomic consistent SQLite snapshot
      const escapedTemp = tempDbPath.replace(/'/g, "''");
      db.exec(`VACUUM INTO '${escapedTemp}'`);

      const rawSnapshot = fs.readFileSync(tempDbPath);
      const checksum = sha256Hex(rawSnapshot);
      const encryptedPayload = encryptBuffer(rawSnapshot, config.backupKey);
      fs.writeFileSync(finalPath, encryptedPayload, { mode: 0o600 });

      db.prepare(`
        INSERT INTO backups (id, filename, size_bytes, sha256_checksum, encryption_algo, trigger_type, created_by, status, verified_at, notes, created_at)
        VALUES (?, ?, ?, ?, 'AES-256-GCM', ?, ?, 'VALID', ?, ?, ?)
      `).run(id, filename, encryptedPayload.length, checksum, triggerType, createdBy, now, notes, now);

      pruneOldBackups(db);

      return db.prepare('SELECT * FROM backups WHERE id = ?').get(id);
    } finally {
      if (fs.existsSync(tempDbPath)) {
        fs.unlinkSync(tempDbPath);
      }
    }
  }

  function pruneOldBackups(db) {
    const rows = db.prepare(`
      SELECT id, filename FROM backups
      ORDER BY created_at DESC
    `).all();
    if (rows.length <= config.maxBackupsRetained) return;

    const toRemove = rows.slice(config.maxBackupsRetained);
    const delStmt = db.prepare('DELETE FROM backups WHERE id = ?');
    for (const row of toRemove) {
      const filePath = path.join(config.backupDir, row.filename);
      if (fs.existsSync(filePath)) {
        fs.unlinkSync(filePath);
      }
      delStmt.run(row.id);
    }
  }

  function verifyBackup(backupId, actor = { id: 'system', ip: '127.0.0.1' }) {
    const db = dbManager.getDb();
    const record = db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId);
    if (!record) {
      throw new Error('Backup record not found');
    }
    const filePath = path.join(config.backupDir, record.filename);
    if (!fs.existsSync(filePath)) {
      db.prepare("UPDATE backups SET status = 'TAMPERED', verified_at = ? WHERE id = ?").run(Date.now(), backupId);
      triggerBackupAlert('Backup file hilang dari penyimpanan!', record, actor);
      return { valid: false, reason: 'File backup tidak ditemukan', record: db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId) };
    }

    try {
      const encrypted = fs.readFileSync(filePath);
      const plaintext = decryptBuffer(encrypted, config.backupKey);
      const actualHash = sha256Hex(plaintext);
      if (actualHash !== record.sha256_checksum) {
        db.prepare("UPDATE backups SET status = 'TAMPERED', verified_at = ? WHERE id = ?").run(Date.now(), backupId);
        triggerBackupAlert('Checksum SHA-256 backup tidak cocok (indikasi modifikasi/korupsi)!', record, actor);
        return { valid: false, reason: 'Checksum SHA-256 mismatch', record: db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId) };
      }

      db.prepare("UPDATE backups SET status = 'VALID', verified_at = ? WHERE id = ?").run(Date.now(), backupId);
      return { valid: true, sha256: actualHash, record: db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId) };
    } catch (err) {
      db.prepare("UPDATE backups SET status = 'TAMPERED', verified_at = ? WHERE id = ?").run(Date.now(), backupId);
      triggerBackupAlert(`Dekripsi/autentikasi AES-256-GCM gagal: ${err.message}`, record, actor);
      return { valid: false, reason: err.message, record: db.prepare('SELECT * FROM backups WHERE id = ?').get(backupId) };
    }
  }

  function triggerBackupAlert(reason, record, actor) {
    const anomalyEngine = typeof getAnomalyEngine === 'function' ? getAnomalyEngine() : null;
    if (!anomalyEngine) return;
    anomalyEngine.raiseAlert({
      severity: 'CRITICAL',
      category: 'BACKUP_TAMPER_OR_FAILURE',
      title: 'Integritas Data Backup Terganggu',
      description: `Deteksi anomali pada backup ${record.filename}: ${reason}`,
      sourceIp: actor.ip || '127.0.0.1',
      userId: actor.id || null,
      targetPath: `/api/backups/${record.id}/verify`,
      evidence: { backupId: record.id, filename: record.filename, expectedSha256: record.sha256_checksum, reason }
    });
  }

  function restoreBackup(backupId, actor = { id: 'admin', ip: '127.0.0.1' }) {
    const verification = verifyBackup(backupId, actor);
    if (!verification.valid) {
      throw new Error(`Restore dibatalkan: ${verification.reason}`);
    }

    // Safety pre-restore backup first
    const safetyBackup = createEncryptedBackup({
      triggerType: 'PRE_RESTORE',
      createdBy: actor.id || 'admin',
      notes: `Safety snapshot sebelum restore ke ${verification.record.filename}`
    });

    const filePath = path.join(config.backupDir, verification.record.filename);
    const decryptedBytes = decryptBuffer(fs.readFileSync(filePath), config.backupKey);
    const stagingPath = path.join(config.backupDir, `.restore-${Date.now()}.db`);

    try {
      fs.writeFileSync(stagingPath, decryptedBytes, { mode: 0o600 });
      // Validate SQLite integrity before swapping live database
      const checkDb = new DatabaseSync(stagingPath);
      const integrity = checkDb.prepare('PRAGMA integrity_check').get();
      checkDb.close();
      if (!integrity || integrity.integrity_check !== 'ok') {
        throw new Error('SQLite integrity_check pada file backup gagal');
      }

      dbManager.close();
      for (const suffix of ['', '-wal', '-shm']) {
        const p = `${config.dbPath}${suffix}`;
        if (fs.existsSync(p)) {
          fs.unlinkSync(p);
        }
      }
      fs.copyFileSync(stagingPath, config.dbPath);
      const restoredDb = dbManager.reopen();

      // Re-record safety backup entry in restored DB if it wasn't present in older snapshot
      const existsSafety = restoredDb.prepare('SELECT id FROM backups WHERE id = ?').get(safetyBackup.id);
      if (!existsSafety) {
        restoredDb.prepare(`
          INSERT INTO backups (id, filename, size_bytes, sha256_checksum, encryption_algo, trigger_type, created_by, status, verified_at, notes, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          safetyBackup.id,
          safetyBackup.filename,
          safetyBackup.size_bytes,
          safetyBackup.sha256_checksum,
          safetyBackup.encryption_algo,
          safetyBackup.trigger_type,
          safetyBackup.created_by,
          safetyBackup.status,
          safetyBackup.verified_at,
          safetyBackup.notes,
          safetyBackup.created_at
        );
      }

      restoredDb.prepare("UPDATE backups SET status = 'RESTORED', verified_at = ? WHERE id = ?").run(Date.now(), backupId);

      const anomalyEngine = typeof getAnomalyEngine === 'function' ? getAnomalyEngine() : null;
      if (anomalyEngine) {
        anomalyEngine.raiseAlert({
          severity: 'MEDIUM',
          category: 'BACKUP_RESTORE_EXECUTED',
          title: 'Pemulihan Database (Restore) Dijalankan',
          description: `Database dipulihkan dari snapshot terenkripsi ${verification.record.filename}. Safety snapshot: ${safetyBackup.filename}.`,
          sourceIp: actor.ip || '127.0.0.1',
          userId: actor.id || null,
          targetPath: `/api/backups/${backupId}/restore`,
          evidence: { restoredBackupId: backupId, safetyBackupId: safetyBackup.id }
        });
      }

      return {
        restoredFrom: verification.record,
        safetyBackup
      };
    } catch (err) {
      dbManager.reopen();
      throw err;
    } finally {
      if (fs.existsSync(stagingPath)) {
        fs.unlinkSync(stagingPath);
      }
    }
  }

  function listBackups() {
    const db = dbManager.getDb();
    return db.prepare('SELECT * FROM backups ORDER BY created_at DESC').all();
  }

  function ensureInitialBackup() {
    const db = dbManager.getDb();
    const count = db.prepare('SELECT COUNT(*) AS cnt FROM backups').get().cnt;
    if (count === 0) {
      createEncryptedBackup({
        triggerType: 'AUTO',
        createdBy: 'system',
        notes: 'Initial encrypted baseline backup'
      });
    }
  }

  function startScheduler() {
    ensureInitialBackup();
    if (timer) return;
    timer = setInterval(() => {
      try {
        createEncryptedBackup({
          triggerType: 'AUTO',
          createdBy: 'scheduler',
          notes: 'Scheduled automatic encrypted backup'
        });
      } catch (err) {
        console.error('[BackupScheduler] Error:', err.message);
      }
    }, config.backupIntervalMs);
    if (typeof timer.unref === 'function') timer.unref();
  }

  function stopScheduler() {
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
  }

  return {
    createEncryptedBackup,
    verifyBackup,
    restoreBackup,
    listBackups,
    ensureInitialBackup,
    startScheduler,
    stopScheduler
  };
}

module.exports = { createBackupEngine };
