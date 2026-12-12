'use strict';

const { DatabaseSync } = require('node:sqlite');
const crypto = require('node:crypto');
const { hashPassword, encryptText } = require('./crypto');

const SEED_PRODUCTS = [
  {
    sku: 'ADI-UB-LGT-01',
    name: 'Ultraboost Light Running',
    category: 'Running',
    price_idr: 3300000,
    stock: 24,
    sizes: ['39', '40', '41', '42', '43', '44'],
    colorway: 'Core Black / Cloud White / Solar Red',
    badge: 'BEST SELLER',
    description: 'Generasi terbaru Ultraboost dengan Light BOOST 30% lebih ringan dan pengembalian energi maksimal.',
    accent_color: '#111111',
    image_url: '/images/ultraboost-light.jpg'
  },
  {
    sku: 'ADI-SMB-OG-02',
    name: 'Samba OG Classics',
    category: 'Originals',
    price_idr: 2200000,
    stock: 35,
    sizes: ['38', '39', '40', '41', '42', '43'],
    colorway: 'Cloud White / Core Black / Gum',
    badge: 'ICONIC',
    description: 'Siluet klasik kulit full-grain dengan suede T-toe dan outsole karet gum khas Originals.',
    accent_color: '#2B2B2B',
    image_url: '/images/samba-og.jpg'
  },
  {
    sku: 'ADI-GZL-IND-03',
    name: 'Gazelle Indoor Terrace',
    category: 'Originals',
    price_idr: 2100000,
    stock: 19,
    sizes: ['38', '39', '40', '41', '42', '43', '44'],
    colorway: 'Collegiate Green / White / Gum',
    badge: 'TRENDING',
    description: 'Sneakers suede premium dengan midsole semi-transparan dan gaya retro terrace autentik.',
    accent_color: '#0D6E4E',
    image_url: '/images/gazelle-indoor.svg'
  },
  {
    sku: 'ADI-PRD-ELT-04',
    name: 'Predator Elite FG',
    category: 'Football',
    price_idr: 4200000,
    stock: 14,
    sizes: ['40', '41', '42', '43', '44'],
    colorway: 'Lucid Blue / Solar Red / White',
    badge: 'PRO GRADE',
    description: 'Sepatu bola profesional dengan sirip Strikeskin HybridTouch 2.0 untuk akurasi tendangan presisi.',
    accent_color: '#0051BA',
    image_url: '/images/predator-elite.svg'
  },
  {
    sku: 'ADI-AE1-BSK-05',
    name: 'Anthony Edwards 1 Low',
    category: 'Basketball',
    price_idr: 2400000,
    stock: 20,
    sizes: ['40', '41', '42', '43', '44', '45'],
    colorway: 'Velocity Lime / Jet Black',
    badge: 'NEW DROP',
    description: 'Sepatu basket signature dengan kombinasi Lightstrike dan JET BOOST untuk akselerasi eksplosif.',
    accent_color: '#84CC16',
    image_url: '/images/ae1-low.jpg'
  },
  {
    sku: 'ADI-ADZ-PRO-06',
    name: 'Adizero Adios Pro 3',
    category: 'Running',
    price_idr: 4000000,
    stock: 11,
    sizes: ['39', '40', '41', '42', '43'],
    colorway: 'Pulse Mint / Core Black',
    badge: 'MARATHON',
    description: 'Sepatu lari maraton dengan ENERGYRODS 2.0 berbahan karbon untuk efisiensi langkah di hari lomba.',
    accent_color: '#10B981',
    image_url: '/images/adizero-pro.jpg'
  },
  {
    sku: 'ADI-STS-LUX-07',
    name: 'Stan Smith Lux',
    category: 'Originals',
    price_idr: 2300000,
    stock: 28,
    sizes: ['38', '39', '40', '41', '42', '43'],
    colorway: 'Off White / Dark Green',
    badge: 'PREMIUM',
    description: 'Edisi mewah kulit lembut dari ujung ke tumit dengan jahitan minimalis dan lidah berlogo emas.',
    accent_color: '#15803D',
    image_url: '/images/stan-smith.jpg'
  },
  {
    sku: 'ADI-DRP-TRN-08',
    name: 'Dropset 3 Trainer',
    category: 'Training',
    price_idr: 2150000,
    stock: 22,
    sizes: ['39', '40', '41', '42', '43', '44'],
    colorway: 'Carbon / Pure Sulfur',
    badge: 'GYM READY',
    description: 'Dirancang khusus untuk latihan beban dengan tumit dual-density stabil dan sidewall TPU kokoh.',
    accent_color: '#EAB308',
    image_url: '/images/dropset-3.jpg'
  },
  {
    sku: 'ADI-F50-ELT-09',
    name: 'F50 Elite Laceless FG',
    category: 'Football',
    price_idr: 4350000,
    stock: 10,
    sizes: ['40', '41', '42', '43', '44'],
    colorway: 'Cloud White / Solar Red / Blue',
    badge: 'SPEED',
    description: 'Upper Fibertouch ultra-tipis tanpa tali dengan Sprintframe 360 untuk kecepatan maksimal di lapangan.',
    accent_color: '#DC2626',
    image_url: '/images/f50-elite.svg'
  },
  {
    sku: 'ADI-HRD-V8-10',
    name: 'Harden Volume 8',
    category: 'Basketball',
    price_idr: 2700000,
    stock: 16,
    sizes: ['41', '42', '43', '44', '45'],
    colorway: 'Sculpted Orange / Black',
    badge: 'SIGNATURE',
    description: 'Desain sangkar EVA teardrop unik dengan full-length JET BOOST untuk kelincahan step-back.',
    accent_color: '#EA580C',
    image_url: '/images/harden-v8.svg'
  },
  {
    sku: 'ADI-TTR-BPK-11',
    name: '4ATHLTS Training Backpack',
    category: 'Accessories',
    price_idr: 750000,
    stock: 40,
    sizes: ['ONE SIZE'],
    colorway: 'Black / White Stripes',
    badge: 'ESSENTIAL',
    description: 'Tas ransel 27L tahan air dengan kompartemen laptop terpisah dan ventilasi sepatu.',
    accent_color: '#18181B',
    image_url: '/images/backpack-4athlts.svg'
  },
  {
    sku: 'ADI-ZNE-HD-12',
    name: 'Z.N.E. Full-Zip Hoodie',
    category: 'Training',
    price_idr: 1650000,
    stock: 26,
    sizes: ['S', 'M', 'L', 'XL'],
    colorway: 'Heather Charcoal / Black',
    badge: 'COMFORT',
    description: 'Jaket tiga lapis berbahan katun doubleknit lembut dengan teknologi AEROREADY untuk fokus harian.',
    accent_color: '#3F3F46',
    image_url: '/images/zne-hoodie.svg'
  },
  {
    sku: 'ADI-SST-TRK-13',
    name: 'Adicolor Classics SST Track Jacket',
    category: 'Originals',
    price_idr: 1450000,
    stock: 25,
    sizes: ['S', 'M', 'L', 'XL'],
    colorway: 'Collegiate Navy / White',
    badge: 'ORIGINALS',
    description: 'Track jacket ikonik dengan kerah rib SST, lengan raglan 3-Stripes klasik, dan bahan tricot daur ulang.',
    accent_color: '#1E3A8A',
    image_url: '/images/sst-track-jacket.svg'
  },
  {
    sku: 'ADI-CAP-TWL-14',
    name: 'Baseball Cotton Twill Cap',
    category: 'Accessories',
    price_idr: 380000,
    stock: 45,
    sizes: ['ONE SIZE'],
    colorway: 'Core Black / White',
    badge: 'DAILY GEAR',
    description: 'Topi katun twill breathable dengan brim melengkung pre-curved dan strap belakang adjustable.',
    accent_color: '#09090B',
    image_url: '/images/twill-cap.svg'
  },
  {
    sku: 'ADI-UCL-BAL-15',
    name: 'UCL Pro Match Football',
    category: 'Football',
    price_idr: 2100000,
    stock: 18,
    sizes: ['SIZE 5'],
    colorway: 'White / Lucid Blue / Volt',
    badge: 'FIFA PRO',
    description: 'Bola pertandingan resmi FIFA Quality Pro dengan konstruksi thermally bonded tanpa jahitan.',
    accent_color: '#1D4ED8',
    image_url: '/images/ucl-football.svg'
  },
  {
    sku: 'ADI-CRW-SCK-16',
    name: 'Cushioned Crew Socks 3-Pack',
    category: 'Accessories',
    price_idr: 290000,
    stock: 60,
    sizes: ['M (39-42)', 'L (43-46)'],
    colorway: 'White / Black',
    badge: '3-PACK',
    description: 'Kaus kaki olahraga dengan bantalan tumit dan ujung kaki serta arch support ergonomis.',
    accent_color: '#27272A',
    image_url: '/images/crew-socks.svg'
  }
];

function initializeSchema(db) {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('customer', 'manager', 'admin')),
      password_hash TEXT NOT NULL,
      phone_enc TEXT,
      address_enc TEXT,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      csrf_token TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      user_agent TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS products (
      id TEXT PRIMARY KEY,
      sku TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      price_idr INTEGER NOT NULL,
      stock INTEGER NOT NULL,
      sizes_json TEXT NOT NULL,
      colorway TEXT NOT NULL,
      badge TEXT NOT NULL,
      description TEXT NOT NULL,
      accent_color TEXT NOT NULL,
      image_url TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS orders (
      id TEXT PRIMARY KEY,
      order_code TEXT NOT NULL UNIQUE,
      user_id TEXT NOT NULL,
      items_json TEXT NOT NULL,
      subtotal_idr INTEGER NOT NULL,
      discount_idr INTEGER NOT NULL,
      total_idr INTEGER NOT NULL,
      shipping_name_enc TEXT NOT NULL,
      shipping_phone_enc TEXT NOT NULL,
      shipping_address_enc TEXT NOT NULL,
      payment_method TEXT NOT NULL,
      payment_last4 TEXT NOT NULL,
      status TEXT NOT NULL,
      integrity_hmac TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS security_alerts (
      id TEXT PRIMARY KEY,
      alert_code TEXT NOT NULL UNIQUE,
      severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM')),
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      user_id TEXT,
      target_path TEXT,
      evidence_json TEXT,
      status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
      acknowledged_by TEXT,
      resolved_by TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS alert_deliveries (
      id TEXT PRIMARY KEY,
      alert_id TEXT NOT NULL,
      recipient_user_id TEXT NOT NULL,
      recipient_role TEXT NOT NULL CHECK(recipient_role IN ('admin', 'manager')),
      recipient_email TEXT NOT NULL,
      channel TEXT NOT NULL,
      delivery_status TEXT NOT NULL,
      delivered_at INTEGER NOT NULL,
      read_at INTEGER,
      FOREIGN KEY (alert_id) REFERENCES security_alerts(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      actor_user_id TEXT,
      actor_role TEXT,
      action TEXT NOT NULL,
      resource TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      outcome TEXT NOT NULL,
      details_json TEXT,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ip_blocklist (
      ip_address TEXT PRIMARY KEY,
      reason TEXT NOT NULL,
      blocked_by TEXT NOT NULL,
      expires_at INTEGER,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS backups (
      id TEXT PRIMARY KEY,
      filename TEXT NOT NULL UNIQUE,
      size_bytes INTEGER NOT NULL,
      sha256_checksum TEXT NOT NULL,
      encryption_algo TEXT NOT NULL,
      trigger_type TEXT NOT NULL,
      created_by TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'VALID',
      verified_at INTEGER,
      notes TEXT,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);
    CREATE INDEX IF NOT EXISTS idx_alerts_status ON security_alerts(status, created_at);
    CREATE INDEX IF NOT EXISTS idx_deliveries_recipient ON alert_deliveries(recipient_user_id, read_at);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
  `);

  const cols = db.prepare('PRAGMA table_info(products)').all();
  if (!cols.some((c) => c.name === 'image_url')) {
    db.exec("ALTER TABLE products ADD COLUMN image_url TEXT NOT NULL DEFAULT ''");
  }
}

function seedDatabase(db, config) {
  const now = Date.now();
  const userCount = db.prepare('SELECT COUNT(*) AS cnt FROM users').get().cnt;
  if (userCount === 0) {
    const insertUser = db.prepare(`
      INSERT INTO users (id, email, name, role, password_hash, phone_enc, address_enc, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const seedUsers = [
      {
        id: 'usr-admin-01',
        email: 'admin@adidas-secure.id',
        name: 'Raka Pratama (Security Admin)',
        role: 'admin',
        password: process.env.SEED_ADMIN_PASS || 'Admin#Adidas2026!',
        phone: '+628119001001',
        address: 'Adidas HQ Cyber Ops, Sudirman Kav 52, Jakarta'
      },
      {
        id: 'usr-manager-01',
        email: 'manager@adidas-secure.id',
        name: 'Sinta Wijaya (Store Manager)',
        role: 'manager',
        password: process.env.SEED_MANAGER_PASS || 'Manager#Adidas2026!',
        phone: '+628119002002',
        address: 'Adidas Flagship Operations, Grand Indonesia, Jakarta'
      },
      {
        id: 'usr-customer-01',
        email: 'customer@adidas-secure.id',
        name: 'Bima Santoso',
        role: 'customer',
        password: process.env.SEED_CUSTOMER_PASS || 'Customer#Adidas2026!',
        phone: '+6281234567890',
        address: 'Jl. Kemang Raya No. 88, Jakarta Selatan'
      }
    ];

    for (const u of seedUsers) {
      insertUser.run(
        u.id,
        u.email,
        u.name,
        u.role,
        hashPassword(u.password),
        encryptText(u.phone, config.piiKey),
        encryptText(u.address, config.piiKey),
        now
      );
    }
  }

  const insertProduct = db.prepare(`
    INSERT INTO products (id, sku, name, category, price_idr, stock, sizes_json, colorway, badge, description, accent_color, image_url, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(sku) DO UPDATE SET
      image_url = CASE WHEN products.image_url = '' THEN excluded.image_url ELSE products.image_url END
  `);

  for (const p of SEED_PRODUCTS) {
    insertProduct.run(
      crypto.randomUUID(),
      p.sku,
      p.name,
      p.category,
      p.price_idr,
      p.stock,
      JSON.stringify(p.sizes),
      p.colorway,
      p.badge,
      p.description,
      p.accent_color,
      p.image_url || '',
      now
    );
  }
}

function createDatabaseManager(config) {
  let db = new DatabaseSync(config.dbPath);
  initializeSchema(db);
  seedDatabase(db, config);

  return {
    getDb() {
      return db;
    },
    reopen() {
      try {
        db.close();
      } catch {
        // ignore if already closed
      }
      db = new DatabaseSync(config.dbPath);
      initializeSchema(db);
      return db;
    },
    close() {
      try {
        db.close();
      } catch {
        // ignore
      }
    }
  };
}

module.exports = { createDatabaseManager, initializeSchema, SEED_PRODUCTS };
