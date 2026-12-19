'use strict';

const { Pool } = require('pg');
const { hashPassword } = require('./auth');

let pool = null;
let schemaPromise = null;

function getConnectionString() {
  return (
    process.env.DATABASE_URL ||
    process.env.POSTGRES_URL ||
    process.env.POSTGRES_PRISMA_URL ||
    ''
  ).trim();
}

function shouldUseSsl(connStr) {
  if (!connStr) return false;
  if (/sslmode=disable/i.test(connStr)) return false;
  if (/localhost|127\.0\.0\.1/i.test(connStr) && !/sslmode=require/i.test(connStr)) return false;
  return true;
}

/**
 * Return the singleton PostgreSQL pool, or null if DATABASE_URL is not configured.
 */
function getPool() {
  const connStr = getConnectionString();
  if (!connStr) return null;
  if (!pool) {
    pool = new Pool({
      connectionString: connStr,
      ssl: shouldUseSsl(connStr) ? { rejectUnauthorized: false } : false,
      max: 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000
    });
  }
  return pool;
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'user',
  plan TEXT NOT NULL DEFAULT 'vitalicio',
  password_hash TEXT NOT NULL,
  must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  activation_code TEXT,
  active_session_id TEXT,
  active_device_id TEXT,
  active_device_label TEXT,
  active_ip TEXT,
  last_login_at TIMESTAMPTZ,
  last_seen_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique ON users (LOWER(email)) WHERE email <> '';

CREATE INDEX IF NOT EXISTS idx_users_username_lower ON users (LOWER(username));

CREATE TABLE IF NOT EXISTS activation_requests (
  id BIGSERIAL PRIMARY KEY,
  request_code TEXT NOT NULL UNIQUE,
  claim_secret TEXT NOT NULL,
  customer_name TEXT NOT NULL,
  customer_phone TEXT NOT NULL,
  customer_email TEXT NOT NULL DEFAULT '',
  desired_username TEXT NOT NULL DEFAULT '',
  pix_amount NUMERIC(10, 2) NOT NULL DEFAULT 19.90,
  status TEXT NOT NULL DEFAULT 'pending',
  issued_username TEXT,
  issued_password_enc TEXT,
  approved_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  approved_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_activation_requests_status ON activation_requests (status, created_at DESC);
ALTER TABLE activation_requests ADD COLUMN IF NOT EXISTS customer_email TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS user_workspaces (
  user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  perfil JSONB NOT NULL DEFAULT '{}'::jsonb,
  pagamento JSONB NOT NULL DEFAULT '{}'::jsonb,
  servicos JSONB NOT NULL DEFAULT '[]'::jsonb,
  orcamentos JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`;

async function seedEnvAdminIfConfigured(db) {
  const adminUser = (process.env.ADMIN_USERNAME || '').trim().toLowerCase();
  const adminPass = (process.env.ADMIN_PASSWORD || '').trim();
  if (!adminUser || !adminPass) return;

  const existing = await db.query(
    'SELECT id FROM users WHERE LOWER(username) = LOWER($1)',
    [adminUser]
  );

  if (existing.rowCount === 0) {
    const res = await db.query(
      `INSERT INTO users (username, full_name, role, plan, password_hash, is_active)
       VALUES ($1, 'Guilherme Lopes (Admin)', 'admin', 'vitalicio', $2, TRUE)
       RETURNING id`,
      [adminUser, hashPassword(adminPass)]
    );
    await db.query(
      'INSERT INTO user_workspaces (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING',
      [res.rows[0].id]
    );
  }
}

/**
 * Ensure PostgreSQL tables exist and optional env-configured admin is seeded.
 */
async function ensureDatabase() {
  const db = getPool();
  if (!db) {
    const err = new Error('DATABASE_URL não configurada no servidor.');
    err.code = 'DB_NOT_CONFIGURED';
    throw err;
  }
  if (!schemaPromise) {
    schemaPromise = (async () => {
      try {
        await db.query(SCHEMA_SQL);
        await seedEnvAdminIfConfigured(db);
        return db;
      } catch (err) {
        schemaPromise = null;
        throw err;
      }
    })();
  }
  return schemaPromise;
}

module.exports = {
  getPool,
  getConnectionString,
  ensureDatabase,
  SCHEMA_SQL
};
