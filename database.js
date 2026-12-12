const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
require('dotenv').config();

const db = new sqlite3.Database('./nocturna.sqlite');

const ENC_KEY = crypto.scryptSync(process.env.ENCRYPTION_KEY || 'llave_maestra_nocturna_2026', 'sal_secreta_nocturna', 32);
const HMAC_KEY = process.env.JWT_SECRET || 'secreto_hmac_nocturna';

function crearHuella(texto) {
  return crypto.createHmac('sha256', HMAC_KEY).update(texto.trim().toLowerCase()).digest('hex');
}

function cifrar(texto) {
  if (!texto) return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  let encrypted = cipher.update(String(texto), 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');
  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
}

function descifrar(paqueteCifrado) {
  if (!paqueteCifrado || !paqueteCifrado.includes(':')) return paqueteCifrado;
  try {
    const [ivHex, authTagHex, encryptedHex] = paqueteCifrado.split(':');
    const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(authTagHex, 'hex'));
    let decrypted = decipher.update(encryptedHex, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  } catch {
    return '[Dato protegido]';
  }
}

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    email_hash TEXT UNIQUE,
    email_encrypted TEXT,
    password TEXT,
    birthdate_encrypted TEXT,
    bio TEXT DEFAULT '',
    is_admin INTEGER DEFAULT 0,
    is_banned INTEGER DEFAULT 0,
    allow_dms INTEGER DEFAULT 1,
    private_profile INTEGER DEFAULT 0
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
  )`);

  const defaultSettings = [
    ['allow_registration', '1'],
    ['enable_stories', '1'],
    ['enable_chat', '1'],
    ['enable_videos', '1'],
    ['maintenance_mode', '0'],
    ['site_announcement', 'Bienvenido a Nocturna +18']
  ];
  defaultSettings.forEach(([k, v]) => {
    db.run(`INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)`, [k, v]);
  });

  db.run(`CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT,
    content TEXT,
    media_url TEXT,
    media_type TEXT,
    likes INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER,
    user_id INTEGER,
    username TEXT,
    text TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS follows (
    follower_id INTEGER,
    following_id INTEGER,
    PRIMARY KEY (follower_id, following_id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS stories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT,
    media_url TEXT,
    media_type TEXT,
    expires_at DATETIME
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_username TEXT,
    receiver_username TEXT,
    text_encrypted TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    message TEXT,
    is_read INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER,
    reporter_username TEXT,
    reason TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
});

module.exports = { db, cifrar, descifrar, crearHuella };
