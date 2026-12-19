'use strict';

require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { ensureDatabase, getConnectionString } = require('./db');
const {
  hashPassword,
  verifyPassword,
  signToken,
  verifyToken,
  encryptText,
  decryptText,
  buildUsernameCandidate,
  generateReadablePassword,
  generateRequestCode
} = require('./auth');

const app = express();
const PORT = parseInt(process.env.PORT || '3000', 10);
const PIX_KEY = '42298943842';
const PIX_BENEFICIARY = 'Guilherme Lopes';
const LIFETIME_PRICE = 19.90;

function getSessionLockMinutes() {
  const parsed = parseInt(process.env.SESSION_LOCK_MINUTES || '30', 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 30;
}

app.use(express.json({ limit: '4mb' }));

// Prevent caching of API responses
app.use('/api', (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  next();
});

const PUBLIC_FILES = new Set([
  'index.html',
  'supabase-config.js',
  'manifest.webmanifest',
  'service-worker.js',
  'sw.js',
  'jspdf.umd.min.js',
  'icon.svg',
  'brand-mark.svg',
  'icon-maskable.svg',
  'brand-official.png',
  'brand-cloud.png',
  'icon-192.png',
  'icon-512.png',
  'gcoder-logo-black.svg',
  'gcoder-logo-white.svg',
  'gcoder-mark.svg'
]);

app.get('/', (_req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/:file', (req, res, next) => {
  const file = req.params.file;
  if (PUBLIC_FILES.has(file)) {
    return res.sendFile(path.join(__dirname, file));
  }
  return next();
});

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) {
    return fwd.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '';
}

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function normalizePhoneDigits(value) {
  let phone = String(value || '').replace(/\D/g, '');
  while (phone.startsWith('55') && phone.length > 11) phone = phone.slice(2);
  return phone;
}

function validateEmail(email) {
  return !email || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function sanitizeUser(row) {
  const lockMinutes = getSessionLockMinutes();
  const lastSeenMs = row.last_seen_at ? new Date(row.last_seen_at).getTime() : 0;
  const isOnline = Boolean(
    row.active_session_id &&
    lastSeenMs &&
    Date.now() - lastSeenMs < lockMinutes * 60 * 1000
  );

  return {
    id: Number(row.id),
    username: row.username,
    fullName: row.full_name || '',
    phone: row.phone || '',
    email: row.email || '',
    role: row.role,
    plan: row.plan || 'vitalicio',
    mustChangePassword: Boolean(row.must_change_password),
    isActive: Boolean(row.is_active),
    activationCode: row.activation_code || null,
    isOnline,
    hasActiveSession: Boolean(row.active_session_id),
    activeDeviceLabel: row.active_device_label || null,
    lastLoginAt: row.last_login_at,
    lastSeenAt: row.last_seen_at,
    createdAt: row.created_at
  };
}

function dbErrorResponse(res, err) {
  if (err && err.code === 'DB_NOT_CONFIGURED') {
    return res.status(503).json({
      error: 'DB_NOT_CONFIGURED',
      message: 'Banco de dados ainda não configurado. Defina a variável DATABASE_URL no servidor.'
    });
  }
  console.error('[DB/API Error]', err);
  return res.status(500).json({
    error: 'INTERNAL_ERROR',
    message: 'Erro interno ao processar operação no banco de dados.'
  });
}

async function requireAuth(req, res, next) {
  try {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const payload = verifyToken(token);
    if (!payload || !payload.uid || !payload.sid) {
      return res.status(401).json({
        error: 'UNAUTHORIZED',
        message: 'Sessão inválida ou expirada. Faça login novamente.'
      });
    }

    const db = await ensureDatabase();
    const result = await db.query('SELECT * FROM users WHERE id = $1', [payload.uid]);
    if (result.rowCount === 0) {
      return res.status(401).json({
        error: 'USER_NOT_FOUND',
        message: 'Usuário não encontrado.'
      });
    }

    const user = result.rows[0];
    if (!user.is_active) {
      return res.status(403).json({
        error: 'ACCOUNT_DISABLED',
        message: 'Esta conta foi desativada pelo administrador.'
      });
    }

    if (!user.active_session_id || user.active_session_id !== payload.sid) {
      return res.status(401).json({
        error: 'SESSION_INVALIDATED',
        message: 'Sessão encerrada ou desconectada. Faça login novamente.'
      });
    }

    if (user.must_change_password && req.path !== '/api/auth/change-password') {
      return res.status(403).json({
        error: 'PASSWORD_CHANGE_REQUIRED',
        message: 'Troque sua senha temporária antes de continuar.'
      });
    }

    req.db = db;
    req.user = user;
    req.auth = payload;
    return next();
  } catch (err) {
    return dbErrorResponse(res, err);
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({
      error: 'FORBIDDEN',
      message: 'Acesso restrito ao administrador.'
    });
  }
  return next();
}

async function findAvailableUsername(db, rawBase) {
  const base = buildUsernameCandidate(rawBase);
  const exact = await db.query('SELECT id FROM users WHERE LOWER(username) = LOWER($1)', [base]);
  if (exact.rowCount === 0) return base;

  for (let i = 0; i < 20; i++) {
    const suffix = crypto.randomInt(10, 999);
    const candidate = `${base}${suffix}`;
    const check = await db.query('SELECT id FROM users WHERE LOWER(username) = LOWER($1)', [candidate]);
    if (check.rowCount === 0) return candidate;
  }
  return `${base}.${Date.now().toString().slice(-4)}`;
}

// ===================== HEALTH & BOOTSTRAP =====================
app.get('/api/health', async (_req, res) => {
  const dbConfigured = Boolean(getConnectionString());
  const baseInfo = {
    ok: true,
    dbConfigured,
    dbConnected: false,
    needsAdminSetup: false,
    sessionLockMinutes: getSessionLockMinutes(),
    pix: {
      type: 'CPF',
      key: PIX_KEY,
      beneficiary: PIX_BENEFICIARY,
      price: LIFETIME_PRICE
    },
    ownerWhatsapp: (process.env.OWNER_WHATSAPP || '').replace(/\D/g, '')
  };

  if (!dbConfigured) {
    return res.json(baseInfo);
  }

  try {
    const db = await ensureDatabase();
    const adminCount = await db.query("SELECT COUNT(*)::int AS cnt FROM users WHERE role = 'admin'");
    return res.json({
      ...baseInfo,
      dbConnected: true,
      needsAdminSetup: adminCount.rows[0].cnt === 0
    });
  } catch (err) {
    return res.json({
      ...baseInfo,
      ok: false,
      dbError: err.message
    });
  }
});

app.post('/api/admin/bootstrap', async (req, res) => {
  try {
    const db = await ensureDatabase();
    const adminCount = await db.query("SELECT COUNT(*)::int AS cnt FROM users WHERE role = 'admin'");
    if (adminCount.rows[0].cnt > 0) {
      return res.status(403).json({
        error: 'ADMIN_ALREADY_EXISTS',
        message: 'O administrador já está configurado neste banco.'
      });
    }

    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '').trim();
    const fullName = String(req.body.fullName || 'Guilherme Lopes').trim();
    const deviceId = String(req.body.deviceId || crypto.randomUUID()).slice(0, 120);
    const deviceLabel = String(req.body.deviceLabel || 'Admin Web').slice(0, 120);

    if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
      return res.status(400).json({ message: 'Usuário inválido (3-32 caracteres: letras, números, . _ -).' });
    }
    if (password.length < 6) {
      return res.status(400).json({ message: 'A senha do admin deve ter pelo menos 6 caracteres.' });
    }

    const sid = crypto.randomUUID();
    const ip = getClientIp(req);
    const inserted = await db.query(
      `INSERT INTO users (username, full_name, role, plan, password_hash, is_active, active_session_id, active_device_id, active_device_label, active_ip, last_login_at, last_seen_at)
       VALUES ($1, $2, 'admin', 'vitalicio', $3, TRUE, $4, $5, $6, $7, NOW(), NOW())
       RETURNING *`,
      [username, fullName, hashPassword(password), sid, deviceId, deviceLabel, ip]
    );
    const user = inserted.rows[0];
    await db.query('INSERT INTO user_workspaces (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING', [user.id]);

    const token = signToken({ uid: Number(user.id), username: user.username, role: user.role, sid, did: deviceId });
    return res.status(201).json({ token, user: sanitizeUser(user) });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

// ===================== AUTH & SINGLE-SESSION LOCK =====================
app.post('/api/auth/login', async (req, res) => {
  try {
    const db = await ensureDatabase();
    const username = String(req.body.username || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const deviceId = String(req.body.deviceId || '').trim().slice(0, 120);
    const deviceLabel = String(req.body.deviceLabel || 'Navegador').trim().slice(0, 120);

    if (!username || !password) {
      return res.status(400).json({ message: 'Informe usuário e senha.' });
    }
    if (!deviceId) {
      return res.status(400).json({ message: 'Identificador do dispositivo ausente.' });
    }

    const result = await db.query('SELECT * FROM users WHERE LOWER(username) = LOWER($1)', [username]);
    if (result.rowCount === 0) {
      return res.status(401).json({ error: 'INVALID_CREDENTIALS', message: 'Usuário ou senha inválidos.' });
    }

    const user = result.rows[0];
    if (!verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'INVALID_CREDENTIALS', message: 'Usuário ou senha inválidos.' });
    }

    if (!user.is_active) {
      return res.status(403).json({
        error: 'ACCOUNT_DISABLED',
        message: 'Esta conta está bloqueada. Fale com o suporte.'
      });
    }

    // Single active session check (anti-sharing across browsers/APKs)
    const lockMinutes = getSessionLockMinutes();
    const lastSeenMs = user.last_seen_at ? new Date(user.last_seen_at).getTime() : 0;
    const withinLockWindow = lastSeenMs > 0 && (Date.now() - lastSeenMs) < lockMinutes * 60 * 1000;

    if (
      user.active_session_id &&
      user.active_device_id &&
      user.active_device_id !== deviceId &&
      withinLockWindow
    ) {
      return res.status(409).json({
        error: 'SESSION_ACTIVE_ELSEWHERE',
        message: `Esta conta já está conectada em outro dispositivo (${user.active_device_label || 'outro aparelho'}). Para evitar compartilhamento, encerre a sessão lá clicando em "Sair" antes de entrar aqui.`,
        activeDevice: user.active_device_label || 'Outro dispositivo',
        lastSeenAt: user.last_seen_at,
        lockMinutes
      });
    }

    const sid = crypto.randomUUID();
    const ip = getClientIp(req);
    const updated = await db.query(
      `UPDATE users
       SET active_session_id = $1,
           active_device_id = $2,
           active_device_label = $3,
           active_ip = $4,
           last_login_at = NOW(),
           last_seen_at = NOW(),
           updated_at = NOW()
       WHERE id = $5
       RETURNING *`,
      [sid, deviceId, deviceLabel, ip, user.id]
    );

    const updatedUser = updated.rows[0];
    const token = signToken({
      uid: Number(updatedUser.id),
      username: updatedUser.username,
      role: updatedUser.role,
      sid,
      did: deviceId
    });

    return res.json({
      token,
      user: sanitizeUser(updatedUser)
    });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    await req.db.query('UPDATE users SET last_seen_at = NOW() WHERE id = $1', [req.user.id]);
    return res.json({ user: sanitizeUser(req.user) });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.post('/api/auth/heartbeat', requireAuth, async (req, res) => {
  try {
    await req.db.query('UPDATE users SET last_seen_at = NOW() WHERE id = $1', [req.user.id]);
    return res.json({ ok: true, ts: new Date().toISOString() });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.post('/api/auth/change-password', requireAuth, async (req, res) => {
  try {
    const newPassword = String(req.body.newPassword || '');
    if (newPassword.length < 8) {
      return res.status(400).json({ message: 'A nova senha deve ter pelo menos 8 caracteres.' });
    }
    const result = await req.db.query(
      `UPDATE users
       SET password_hash = $1, must_change_password = FALSE, updated_at = NOW()
       WHERE id = $2
       RETURNING *`,
      [hashPassword(newPassword), req.user.id]
    );
    await req.db.query(
      'UPDATE activation_requests SET issued_password_enc = NULL WHERE issued_username = $1',
      [req.user.username]
    );
    return res.json({ ok: true, user: sanitizeUser(result.rows[0]) });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.post('/api/auth/logout', requireAuth, async (req, res) => {
  try {
    await req.db.query(
      `UPDATE users
       SET active_session_id = NULL,
           active_device_id = NULL,
           active_device_label = NULL,
           active_ip = NULL,
           updated_at = NOW()
       WHERE id = $1 AND active_session_id = $2`,
      [req.user.id, req.auth.sid]
    );
    return res.json({ ok: true });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

// ===================== WORKSPACE CLOUD SYNC =====================
app.get('/api/workspace', requireAuth, async (req, res) => {
  try {
    await req.db.query('UPDATE users SET last_seen_at = NOW() WHERE id = $1', [req.user.id]);
    const ws = await req.db.query('SELECT perfil, pagamento, servicos, orcamentos, updated_at FROM user_workspaces WHERE user_id = $1', [req.user.id]);
    if (ws.rowCount === 0) {
      await req.db.query('INSERT INTO user_workspaces (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING', [req.user.id]);
      return res.json({ perfil: {}, pagamento: {}, servicos: [], orcamentos: [] });
    }
    return res.json(ws.rows[0]);
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.put('/api/workspace', requireAuth, async (req, res) => {
  try {
    const perfil = req.body.perfil && typeof req.body.perfil === 'object' ? req.body.perfil : {};
    const pagamento = req.body.pagamento && typeof req.body.pagamento === 'object' ? req.body.pagamento : {};
    const servicos = Array.isArray(req.body.servicos) ? req.body.servicos : [];
    const orcamentos = Array.isArray(req.body.orcamentos) ? req.body.orcamentos : [];

    await req.db.query(
      `INSERT INTO user_workspaces (user_id, perfil, pagamento, servicos, orcamentos, updated_at)
       VALUES ($1, $2::jsonb, $3::jsonb, $4::jsonb, $5::jsonb, NOW())
       ON CONFLICT (user_id) DO UPDATE SET
         perfil = EXCLUDED.perfil,
         pagamento = EXCLUDED.pagamento,
         servicos = EXCLUDED.servicos,
         orcamentos = EXCLUDED.orcamentos,
         updated_at = NOW()`,
      [req.user.id, JSON.stringify(perfil), JSON.stringify(pagamento), JSON.stringify(servicos), JSON.stringify(orcamentos)]
    );
    await req.db.query('UPDATE users SET last_seen_at = NOW() WHERE id = $1', [req.user.id]);
    return res.json({ ok: true });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

// ===================== ACTIVATION REQUESTS (AUTOMATED PIX FLOW) =====================
app.post('/api/activation-requests', async (req, res) => {
  try {
    const db = await ensureDatabase();
    const customerName = String(req.body.customerName || '').trim();
    const customerPhone = normalizePhoneDigits(req.body.customerPhone || '');
    const customerEmail = normalizeEmail(req.body.customerEmail || '');
    const desiredUsername = String(req.body.desiredUsername || '').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');

    if (customerName.length < 2) {
      return res.status(400).json({ message: 'Informe seu nome completo.' });
    }
    if (customerPhone.replace(/\D/g, '').length < 10) {
      return res.status(400).json({ message: 'Informe seu WhatsApp com DDD.' });
    }
    if (!validateEmail(customerEmail)) {
      return res.status(400).json({ message: 'Informe um e-mail válido.' });
    }
    const duplicate = await db.query(
      `SELECT username, email, phone FROM users
       WHERE LOWER(username) = LOWER($1) OR ($2 <> '' AND LOWER(email) = LOWER($2))
          OR regexp_replace(phone, '\\D', '', 'g') = $3
       LIMIT 1`,
      [desiredUsername, customerEmail, customerPhone]
    );
    if (duplicate.rowCount > 0) {
      const d = duplicate.rows[0];
      return res.status(409).json({ message: d.username && d.username.toLowerCase() === desiredUsername ? 'Este usuário já existe.' : d.email && d.email.toLowerCase() === customerEmail ? 'Este e-mail já está cadastrado.' : 'Este WhatsApp já está cadastrado.' });
    }

    const pendingDuplicate = await db.query(
      `SELECT id FROM activation_requests
       WHERE status = 'pending' AND (($1 <> '' AND LOWER(desired_username) = LOWER($1)) OR LOWER(customer_email) = LOWER($2)
          OR regexp_replace(customer_phone, '\\D', '', 'g') = $3) LIMIT 1`,
      [desiredUsername, customerEmail, customerPhone]
    );
    if (pendingDuplicate.rowCount > 0) {
      return res.status(409).json({ message: 'Já existe um pedido pendente com este usuário, e-mail ou WhatsApp.' });
    }

    let requestCode = generateRequestCode();
    for (let i = 0; i < 8; i++) {
      const exists = await db.query('SELECT id FROM activation_requests WHERE request_code = $1', [requestCode]);
      if (exists.rowCount === 0) break;
      requestCode = generateRequestCode();
    }

    const claimSecret = crypto.randomBytes(16).toString('hex');

    await db.query(
      `INSERT INTO activation_requests (request_code, claim_secret, customer_name, customer_phone, customer_email, desired_username, pix_amount, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending')`,
      [requestCode, claimSecret, customerName, customerPhone, customerEmail, desiredUsername, LIFETIME_PRICE]
    );

    return res.status(201).json({
      requestCode,
      claimSecret,
      status: 'pending',
      pixKey: PIX_KEY,
      pixBeneficiary: PIX_BENEFICIARY,
      amount: LIFETIME_PRICE
    });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.get('/api/activation-requests/:code/status', async (req, res) => {
  try {
    const db = await ensureDatabase();
    const code = String(req.params.code || '').trim().toUpperCase();
    const claimSecret = String(req.query.claimSecret || '').trim();
    const phoneDigits = String(req.query.phone || '').replace(/\D/g, '');

    if (!code) {
      return res.status(400).json({ message: 'Código inválido.' });
    }

    const result = await db.query('SELECT * FROM activation_requests WHERE UPPER(request_code) = $1', [code]);
    if (result.rowCount === 0) {
      return res.status(404).json({ message: 'Código de ativação não encontrado.' });
    }

    const row = result.rows[0];
    const rowPhoneDigits = String(row.customer_phone || '').replace(/\D/g, '');
    const authorized =
      (claimSecret && claimSecret === row.claim_secret) ||
      (phoneDigits.length >= 8 && rowPhoneDigits.endsWith(phoneDigits.slice(-8)));

    if (!authorized) {
      return res.status(403).json({ message: 'Informe o mesmo WhatsApp cadastrado neste pedido para consultar.' });
    }

    const payload = {
      requestCode: row.request_code,
      status: row.status,
      customerName: row.customer_name,
      createdAt: row.created_at,
      approvedAt: row.approved_at
    };

    if (row.status === 'approved' && row.issued_username && row.issued_password_enc) {
      payload.username = row.issued_username;
      payload.password = decryptText(row.issued_password_enc);
    }

    return res.json(payload);
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

// ===================== OWNER ADMIN ROUTES =====================
app.get('/api/admin/overview', requireAuth, requireAdmin, async (req, res) => {
  try {
    const lockMinutes = getSessionLockMinutes();
    const [usersAgg, reqAgg] = await Promise.all([
      req.db.query(
        `SELECT
           COUNT(*) FILTER (WHERE role = 'user')::int AS total_customers,
           COUNT(*) FILTER (WHERE role = 'user' AND is_active = TRUE)::int AS active_customers,
           COUNT(*) FILTER (WHERE active_session_id IS NOT NULL AND last_seen_at > NOW() - ($1 || ' minutes')::interval)::int AS online_now
         FROM users`,
        [String(lockMinutes)]
      ),
      req.db.query(
        `SELECT
           COUNT(*) FILTER (WHERE status = 'pending')::int AS pending_requests,
           COUNT(*) FILTER (WHERE status = 'approved')::int AS approved_requests
         FROM activation_requests`
      )
    ]);

    const u = usersAgg.rows[0];
    const r = reqAgg.rows[0];
    return res.json({
      totalCustomers: u.total_customers,
      activeCustomers: u.active_customers,
      onlineNow: u.online_now,
      pendingRequests: r.pending_requests,
      approvedRequests: r.approved_requests,
      estimatedRevenue: Number((u.total_customers * LIFETIME_PRICE).toFixed(2)),
      sessionLockMinutes: lockMinutes
    });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.get('/api/admin/requests', requireAuth, requireAdmin, async (req, res) => {
  try {
    const result = await req.db.query(
      `SELECT * FROM activation_requests
       ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, created_at DESC
       LIMIT 100`
    );
    const items = result.rows.map((r) => ({
      id: Number(r.id),
      requestCode: r.request_code,
      customerName: r.customer_name,
      customerPhone: r.customer_phone,
      customerEmail: r.customer_email || '',
      desiredUsername: r.desired_username,
      pixAmount: Number(r.pix_amount),
      status: r.status,
      issuedUsername: r.issued_username,
      issuedPassword: r.issued_password_enc ? decryptText(r.issued_password_enc) : null,
      approvedBy: r.approved_by,
      createdAt: r.created_at,
      approvedAt: r.approved_at
    }));
    return res.json({ requests: items });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.post('/api/admin/requests/:id/approve', requireAuth, requireAdmin, async (req, res) => {
  const client = await req.db.connect();
  try {
    const reqId = parseInt(req.params.id, 10);
    if (!Number.isFinite(reqId)) {
      return res.status(400).json({ message: 'ID de pedido inválido.' });
    }

    await client.query('BEGIN');
    const reqRes = await client.query('SELECT * FROM activation_requests WHERE id = $1 FOR UPDATE', [reqId]);
    if (reqRes.rowCount === 0) {
      await client.query('ROLLBACK');
      return res.status(404).json({ message: 'Pedido não encontrado.' });
    }

    const ar = reqRes.rows[0];
    if (ar.status === 'approved' && ar.issued_username) {
      await client.query('ROLLBACK');
      return res.json({
        alreadyApproved: true,
        requestCode: ar.request_code,
        credentials: {
          username: ar.issued_username,
          password: ar.issued_password_enc ? decryptText(ar.issued_password_enc) : ''
        }
      });
    }

    const customUsername = String(req.body.username || '').trim().toLowerCase();
    const customPassword = String(req.body.password || '').trim();

    let finalUsername = '';
    if (customUsername) {
      if (!/^[a-z0-9._-]{3,32}$/.test(customUsername)) {
        await client.query('ROLLBACK');
        return res.status(400).json({ message: 'Usuário inválido (3-32 caracteres: letras, números, . _ -).' });
      }
      const dup = await client.query('SELECT id FROM users WHERE LOWER(username) = LOWER($1)', [customUsername]);
      if (dup.rowCount > 0) {
        await client.query('ROLLBACK');
        return res.status(409).json({ message: 'Este nome de usuário já está em uso.' });
      }
      finalUsername = customUsername;
    } else {
      finalUsername = await findAvailableUsername(client, ar.desired_username || ar.customer_name);
    }

    const finalPassword = customPassword.length >= 4 ? customPassword : generateReadablePassword();
    const passwordHash = hashPassword(finalPassword);

    const userIns = await client.query(
      `INSERT INTO users (username, full_name, phone, email, role, plan, password_hash, must_change_password, is_active, activation_code)
       VALUES ($1, $2, $3, $4, 'user', 'vitalicio', $5, TRUE, TRUE, $6)
       RETURNING *`,
      [finalUsername, ar.customer_name, ar.customer_phone, ar.customer_email || '', passwordHash, ar.request_code]
    );

    await client.query(
      'INSERT INTO user_workspaces (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING',
      [userIns.rows[0].id]
    );

    await client.query(
      `UPDATE activation_requests
       SET status = 'approved',
           issued_username = $1,
           issued_password_enc = $2,
           approved_by = $3,
           approved_at = NOW()
       WHERE id = $4`,
      [finalUsername, encryptText(finalPassword), req.user.username, reqId]
    );

    await client.query('COMMIT');
    return res.json({
      ok: true,
      requestCode: ar.request_code,
      user: sanitizeUser(userIns.rows[0]),
      credentials: {
        username: finalUsername,
        password: finalPassword
      }
    });
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    return dbErrorResponse(res, err);
  } finally {
    client.release();
  }
});

app.post('/api/admin/requests/:id/reject', requireAuth, requireAdmin, async (req, res) => {
  try {
    const reqId = parseInt(req.params.id, 10);
    await req.db.query(
      `UPDATE activation_requests SET status = 'rejected', approved_by = $1 WHERE id = $2 AND status = 'pending'`,
      [req.user.username, reqId]
    );
    return res.json({ ok: true });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.get('/api/admin/users', requireAuth, requireAdmin, async (req, res) => {
  try {
    const result = await req.db.query('SELECT * FROM users ORDER BY role DESC, created_at DESC');
    return res.json({ users: result.rows.map(sanitizeUser) });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.post('/api/admin/users', requireAuth, requireAdmin, async (req, res) => {
  try {
    const fullName = String(req.body.fullName || '').trim();
    const phone = normalizePhoneDigits(req.body.phone || '');
    const email = normalizeEmail(req.body.email || '');
    const rawUser = String(req.body.username || '').trim().toLowerCase();
    const rawPass = String(req.body.password || '').trim();
    const role = req.body.role === 'admin' ? 'admin' : 'user';

    if (!fullName) {
      return res.status(400).json({ message: 'Informe o nome do cliente.' });
    }
    if (phone.length < 10) return res.status(400).json({ message: 'Informe um WhatsApp válido com DDD.' });
    if (!validateEmail(email)) return res.status(400).json({ message: 'Informe um e-mail válido.' });

    const username = rawUser || await findAvailableUsername(req.db, fullName);
    if (!/^[a-z0-9._-]{3,32}$/.test(username)) {
      return res.status(400).json({ message: 'Usuário inválido (3-32 caracteres: letras, números, . _ -).' });
    }

    const dup = await req.db.query(
      `SELECT id, username, email, phone FROM users
       WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($2)
          OR regexp_replace(phone, '\\D', '', 'g') = $3 LIMIT 1`,
      [username, email, phone]
    );
    if (dup.rowCount > 0) {
      return res.status(409).json({ message: 'Este nome de usuário já existe.' });
    }

    const password = rawPass.length >= 4 ? rawPass : generateReadablePassword();
    const inserted = await req.db.query(
      `INSERT INTO users (username, full_name, phone, email, role, plan, password_hash, must_change_password, is_active)
       VALUES ($1, $2, $3, $4, $5, 'vitalicio', $6, TRUE, TRUE)
       RETURNING *`,
      [username, fullName, phone, email, role, hashPassword(password)]
    );

    await req.db.query(
      'INSERT INTO user_workspaces (user_id) VALUES ($1) ON CONFLICT (user_id) DO NOTHING',
      [inserted.rows[0].id]
    );

    return res.status(201).json({
      user: sanitizeUser(inserted.rows[0]),
      credentials: { username, password }
    });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.put('/api/admin/users/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const userId = parseInt(req.params.id, 10);
    const fullName = String(req.body.fullName || '').trim();
    const username = String(req.body.username || '').trim().toLowerCase();
    const phone = normalizePhoneDigits(req.body.phone || '');
    const email = normalizeEmail(req.body.email || '');
    if (!Number.isFinite(userId) || !fullName || !/^[a-z0-9._-]{3,32}$/.test(username)) {
      return res.status(400).json({ message: 'Nome ou usuário inválido.' });
    }
    if (phone.length < 10) return res.status(400).json({ message: 'Informe um WhatsApp válido com DDD.' });
    if (!validateEmail(email)) return res.status(400).json({ message: 'Informe um e-mail válido.' });
    const dup = await req.db.query(
      `SELECT id, username, email, phone FROM users
       WHERE id <> $1 AND (LOWER(username) = LOWER($2) OR LOWER(email) = LOWER($3)
          OR regexp_replace(phone, '\\D', '', 'g') = $4) LIMIT 1`,
      [userId, username, email, phone]
    );
    if (dup.rowCount > 0) {
      const d = dup.rows[0];
      const message = d.username.toLowerCase() === username ? 'Este usuário já existe.' : d.email.toLowerCase() === email ? 'Este e-mail já está cadastrado.' : 'Este WhatsApp já está cadastrado.';
      return res.status(409).json({ message });
    }
    const result = await req.db.query(
      `UPDATE users SET full_name = $1, username = $2, phone = $3, email = $4, updated_at = NOW()
       WHERE id = $5 RETURNING *`,
      [fullName, username, phone, email, userId]
    );
    if (result.rowCount === 0) return res.status(404).json({ message: 'Usuário não encontrado.' });
    return res.json({ ok: true, user: sanitizeUser(result.rows[0]) });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.post('/api/admin/users/:id/disconnect', requireAuth, requireAdmin, async (req, res) => {
  try {
    const userId = parseInt(req.params.id, 10);
    await req.db.query(
      `UPDATE users
       SET active_session_id = NULL,
           active_device_id = NULL,
           active_device_label = NULL,
           active_ip = NULL,
           updated_at = NOW()
       WHERE id = $1`,
      [userId]
    );
    return res.json({ ok: true });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.post('/api/admin/users/:id/reset-password', requireAuth, requireAdmin, async (req, res) => {
  try {
    const userId = parseInt(req.params.id, 10);
    const customPass = String(req.body.password || '').trim();
    const newPassword = customPass.length >= 4 ? customPass : generateReadablePassword();
    await req.db.query(
      `UPDATE users
       SET password_hash = $1,
           must_change_password = TRUE,
           active_session_id = NULL,
           active_device_id = NULL,
           active_device_label = NULL,
           updated_at = NOW()
       WHERE id = $2`,
      [hashPassword(newPassword), userId]
    );
    return res.json({ ok: true, password: newPassword });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.post('/api/admin/users/:id/toggle-active', requireAuth, requireAdmin, async (req, res) => {
  try {
    const userId = parseInt(req.params.id, 10);
    if (userId === Number(req.user.id)) {
      return res.status(400).json({ message: 'Você não pode bloquear sua própria conta admin.' });
    }
    const result = await req.db.query(
      `UPDATE users
       SET is_active = NOT is_active,
           active_session_id = CASE WHEN is_active THEN NULL ELSE active_session_id END,
           active_device_id = CASE WHEN is_active THEN NULL ELSE active_device_id END,
           updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [userId]
    );
    if (result.rowCount === 0) return res.status(404).json({ message: 'Usuário não encontrado.' });
    return res.json({ user: sanitizeUser(result.rows[0]) });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

app.delete('/api/admin/users/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const userId = parseInt(req.params.id, 10);
    if (userId === Number(req.user.id)) {
      return res.status(400).json({ message: 'Você não pode excluir sua própria conta admin.' });
    }
    await req.db.query('DELETE FROM users WHERE id = $1', [userId]);
    return res.json({ ok: true });
  } catch (err) {
    return dbErrorResponse(res, err);
  }
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Ar no Preço Certo rodando em http://localhost:${PORT}`);
  });
}

module.exports = app;
