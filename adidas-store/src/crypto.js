'use strict';

const crypto = require('node:crypto');

const MAGIC_HEADER = Buffer.from('ADIDASENC1', 'ascii'); // 10 bytes

function hashPassword(password) {
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('Password must be at least 8 characters');
  }
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, expectedHex] = parts;
  try {
    const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
    const expected = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

function encryptText(plaintext, key) {
  if (plaintext === null || plaintext === undefined) return null;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decryptText(payload, key) {
  if (!payload) return '';
  const parts = String(payload).split(':');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Invalid encrypted payload format');
  }
  const iv = Buffer.from(parts[1], 'hex');
  const tag = Buffer.from(parts[2], 'hex');
  const data = Buffer.from(parts[3], 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
  return decrypted.toString('utf8');
}

function encryptBuffer(buffer, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([MAGIC_HEADER, iv, tag, encrypted]);
}

function decryptBuffer(packedBuffer, key) {
  const headerLen = MAGIC_HEADER.length;
  if (!Buffer.isBuffer(packedBuffer) || packedBuffer.length < headerLen + 12 + 16) {
    throw new Error('Encrypted backup file is malformed or truncated');
  }
  const header = packedBuffer.subarray(0, headerLen);
  if (!crypto.timingSafeEqual(header, MAGIC_HEADER)) {
    throw new Error('Invalid backup magic header');
  }
  const iv = packedBuffer.subarray(headerLen, headerLen + 12);
  const tag = packedBuffer.subarray(headerLen + 12, headerLen + 28);
  const ciphertext = packedBuffer.subarray(headerLen + 28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmacHex(data, secret) {
  return crypto.createHmac('sha256', secret).update(data).digest('hex');
}

function signSessionToken(sessionId, secret) {
  const sig = hmacHex(sessionId, secret);
  return `${sessionId}.${sig}`;
}

function verifySessionToken(token, secret) {
  if (typeof token !== 'string') return null;
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return null;
  const sessionId = token.slice(0, dotIdx);
  const providedSig = token.slice(dotIdx + 1);
  if (!/^[0-9a-f-]+$/i.test(sessionId) || !/^[0-9a-f]{64}$/i.test(providedSig)) {
    return null;
  }
  const expectedSig = hmacHex(sessionId, secret);
  const a = Buffer.from(providedSig, 'hex');
  const b = Buffer.from(expectedSig, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }
  return sessionId;
}

function maskPhone(phone) {
  if (!phone) return '-';
  const s = String(phone).trim();
  if (s.length <= 4) return '****';
  return `${s.slice(0, 3)}****${s.slice(-3)}`;
}

function maskAddress(addr) {
  if (!addr) return '-';
  const s = String(addr).trim();
  if (s.length <= 10) return '****';
  return `${s.slice(0, 8)}... [ENCRYPTED]`;
}

module.exports = {
  hashPassword,
  verifyPassword,
  encryptText,
  decryptText,
  encryptBuffer,
  decryptBuffer,
  sha256Hex,
  hmacHex,
  signSessionToken,
  verifySessionToken,
  maskPhone,
  maskAddress
};
