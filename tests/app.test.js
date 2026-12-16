'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const http = require('node:http');
const { PassThrough } = require('node:stream');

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
} = require('../auth');
const { SCHEMA_SQL } = require('../db');
const app = require('../server');

test('auth: password hash and constant-time verification', () => {
  const hash = hashPassword('MinhaSenha#2026');
  assert.ok(hash.includes(':'));
  assert.equal(verifyPassword('MinhaSenha#2026', hash), true);
  assert.equal(verifyPassword('SenhaErrada', hash), false);
  assert.equal(verifyPassword('MinhaSenha#2026', 'invalid'), false);
});

test('auth: HMAC token signing, verification, and tamper rejection', () => {
  const token = signToken({ uid: 42, username: 'carlos', role: 'user', sid: 'sess-1' });
  const decoded = verifyToken(token);
  assert.equal(decoded.uid, 42);
  assert.equal(decoded.username, 'carlos');
  assert.equal(decoded.sid, 'sess-1');

  const tampered = token.slice(0, -2) + 'xx';
  assert.equal(verifyToken(tampered), null);
});

test('auth: AES-256-GCM encryption and decryption round-trip', () => {
  const secret = 'Ar#8492Km';
  const enc = encryptText(secret);
  assert.notEqual(enc, secret);
  assert.equal(decryptText(enc), secret);
});

test('auth: username, password, and request code generators', () => {
  assert.equal(buildUsernameCandidate('João Pedro Silva'), 'joao.pedro.silva');
  const pwd = generateReadablePassword();
  assert.match(pwd, /^Ar#[2-9]{4}[A-Z][a-z]$/);
  const code = generateRequestCode();
  assert.match(code, /^AR-[2-9A-HJ-NP-Z]{5}$/);
});

test('db schema: creates users, activation_requests, and user_workspaces tables', () => {
  assert.match(SCHEMA_SQL, /CREATE TABLE IF NOT EXISTS users/i);
  assert.match(SCHEMA_SQL, /active_session_id/i);
  assert.match(SCHEMA_SQL, /CREATE TABLE IF NOT EXISTS activation_requests/i);
  assert.match(SCHEMA_SQL, /CREATE TABLE IF NOT EXISTS user_workspaces/i);
});

test('frontend index.html: valid JS syntax, updated Pix/pricing, clean hamburger menu, and mock demo rules', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');

  // No old 29,90 price left
  assert.equal(html.includes('29,90'), false, 'index.html should not contain old R$ 29,90 price');

  // New Pix & lifetime promotional price present
  assert.ok(html.includes('42298943842'));
  assert.ok(html.includes('422.989.438-42'));
  assert.ok(html.includes('Guilherme Lopes'));
  assert.ok(html.includes('19,90'));
  assert.match(html, /promo[cç][aã]o.*limitad/i);
  assert.match(html, /vital[ií]cio/i);

  // Hamburger menu item must not display the price
  const drawerBtnMatch = html.match(/id="drawer-licenca-btn"[\s\S]*?<\/button>/);
  assert.ok(drawerBtnMatch, 'drawer-licenca-btn must exist');
  assert.equal(drawerBtnMatch[0].includes('19,90'), false);
  assert.equal(drawerBtnMatch[0].includes('29,90'), false);

  // Quote modal must NOT close when clicking outside backdrop
  const quoteModalMatch = html.match(/<div id="quote-modal"[^>]*>/);
  assert.ok(quoteModalMatch, 'quote-modal must exist');
  assert.equal(quoteModalMatch[0].includes('closeQuoteModalOutside'), false, 'quote-modal must not close on outside click');

  // Demo login inputs pre-filled without displaying credential hints
  assert.match(html, /id="login-user"[^>]*value="teste"/);
  assert.match(html, /id="login-pass"[^>]*value="teste@123"/);
  assert.equal(html.includes('Use <b>teste</b>'), false, 'Demo login should not display credential hint text');

  // Inline <script> syntax must be valid JS
  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.ok(scriptMatches.length >= 2);
  const mainScript = scriptMatches[scriptMatches.length - 1][1];
  assert.doesNotThrow(() => new vm.Script(mainScript));

  // Voice recording should not call .abort() which breaks iOS re-recording, and validates mic permission
  assert.equal(/recognition\.abort\s*\(/.test(mainScript), false, 'Should not call recognition.abort() for iOS compatibility');
  assert.ok(mainScript.includes('async function ensureMicrophonePermission('), 'Must validate microphone permission before starting');

  // Verify getDisplayQuote enforces 100% mock when not in Full/Admin mode, and buildPixBrCode produces valid CRC16 EMV string
  const sandbox = {
    window: {},
    document: { addEventListener: () => {} },
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    navigator: { userAgent: 'Mozilla/5.0', platform: 'Win32', maxTouchPoints: 0 },
    console
  };
  vm.createContext(sandbox);
  vm.runInContext(mainScript, sandbox);

  // In demo mode (authMode = 'demo'), getDisplayQuote must NEVER leak user-entered data
  vm.runInContext("authMode = 'demo';", sandbox);
  const leaked = sandbox.getDisplayQuote({
    id: 'q1',
    criadoEm: '2026-12-03T12:00:00Z',
    status: 'pendente',
    clienteNome: 'Guí Real Secreto',
    clienteTelefone: '(11) 95368-7653',
    clienteEndereco: 'Rua Secreta 123',
    aparelho: 'Split 18000',
    itens: [{ desc: 'Servico Secreto', val: 999 }],
    total: 999
  });
  assert.equal(leaked.clienteNome, 'Cliente Exemplo (Modo Demo)');
  assert.equal(leaked.total, 750);
  assert.equal(JSON.stringify(leaked).includes('Guí Real Secreto'), false);
  assert.equal(JSON.stringify(leaked).includes('95368'), false);

  // In full mode (authMode = 'full'), getDisplayQuote returns the real quote
  vm.runInContext("authMode = 'full';", sandbox);
  const realOut = sandbox.getDisplayQuote({ id: 'q2', clienteNome: 'Maria Real', total: 620 });
  assert.equal(realOut.clienteNome, 'Maria Real');
  assert.equal(realOut.total, 620);

  // Pix BR Code contains CPF key 42298943842, amount 19.90, and GUILHERME LOPES
  const brCode = sandbox.buildPixBrCode('AR7K9M2');
  assert.ok(brCode.includes('42298943842'));
  assert.ok(brCode.includes('19.90'));
  assert.ok(brCode.includes('GUILHERME LOPES'));
  assert.ok(brCode.includes('AR7K9M2'));

  // CEP mask, formatted address, and spoken visit date/time helpers
  assert.equal(sandbox.formatCepMask('01310100'), '01310-100');
  assert.equal(
    sandbox.buildFormattedAddress({ rua: 'Av Paulista', numero: '1000', bairro: 'Bela Vista', cidade: 'São Paulo', estado: 'SP', cep: '01310100' }),
    'Av Paulista, 1000 - Bela Vista - São Paulo/SP - CEP 01310-100'
  );
  assert.equal(sandbox.parseSpokenVisitDate('data 20/12/2026'), '2026-12-20');
  assert.equal(sandbox.parseSpokenVisitDate('visita dia 5 de janeiro de 2027'), '2027-01-05');
  assert.equal(sandbox.parseSpokenVisitTime('as 14:30'), '14:30');
  assert.ok(html.includes('id="f-cep"'));
  assert.ok(html.includes('id="f-data-visita"'));
  assert.ok(html.includes('id="result-agenda-block"'));
  assert.ok(html.includes('viacep.com.br/ws/'));
});

test('supabase setup & adapter: SQL defines RLS + all RPCs and frontend routes to Supabase REST RPC', async () => {
  const sql = fs.readFileSync(path.join(__dirname, '..', 'supabase-setup.sql'), 'utf8');
  const expectedRpcs = [
    'ar_health',
    'ar_admin_bootstrap',
    'ar_login',
    'ar_me',
    'ar_heartbeat',
    'ar_logout',
    'ar_get_workspace',
    'ar_save_workspace',
    'ar_create_activation_request',
    'ar_check_activation_status',
    'ar_admin_overview',
    'ar_admin_requests',
    'ar_admin_approve_request',
    'ar_admin_reject_request',
    'ar_admin_users',
    'ar_admin_create_user',
    'ar_admin_disconnect_user',
    'ar_admin_reset_password',
    'ar_admin_toggle_active',
    'ar_admin_delete_user'
  ];
  for (const fn of expectedRpcs) {
    assert.ok(sql.includes(`public.${fn}(`), `SQL missing function ${fn}`);
    assert.ok(sql.includes(`GRANT EXECUTE ON FUNCTION public.${fn}(`), `SQL missing GRANT for ${fn}`);
  }
  assert.match(sql, /ALTER TABLE public\.users ENABLE ROW LEVEL SECURITY/i);
  assert.match(sql, /ALTER TABLE public\.activation_requests ENABLE ROW LEVEL SECURITY/i);
  assert.match(sql, /ALTER TABLE public\.user_workspaces ENABLE ROW LEVEL SECURITY/i);

  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.ok(html.includes('<script src="supabase-config.js"></script>'));
  const mainScript = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].pop()[1];

  const calls = [];
  const sandbox = {
    window: {
      AR_SUPABASE_CONFIG: {
        url: 'https://demo.supabase.co/rest/v1/',
        anonKey: 'sb_publishable_test_key',
        ownerWhatsapp: '5511999999999'
      }
    },
    document: { addEventListener: () => {} },
    localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
    navigator: { userAgent: 'Mozilla/5.0', platform: 'Win32', maxTouchPoints: 0 },
    URLSearchParams,
    fetch: async (url, opts) => {
      calls.push({ url, opts });
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    },
    console
  };
  vm.createContext(sandbox);
  vm.runInContext(mainScript, sandbox);
  vm.runInContext("authToken = 'tok_123';", sandbox);

  await sandbox.apiFetch('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username: 'carlos', password: '123', deviceId: 'd1', deviceLabel: 'iPhone' })
  });
  await sandbox.apiFetch('/api/activation-requests/AR-7K9M2/status?phone=11999999999');
  await sandbox.apiFetch('/api/admin/requests/5/approve', { method: 'POST', body: '{}' });

  assert.equal(calls[0].url, 'https://demo.supabase.co/rest/v1/rpc/ar_login');
  assert.equal(calls[0].opts.headers.apikey, 'sb_publishable_test_key');
  assert.equal(calls[0].opts.headers.Authorization, undefined);
  assert.equal(calls[1].url, 'https://demo.supabase.co/rest/v1/rpc/ar_check_activation_status');
  assert.equal(calls[2].url, 'https://demo.supabase.co/rest/v1/rpc/ar_admin_approve_request');
});

async function invokeExpress(expressApp, method, url, bodyObj = null) {
  const socket = new PassThrough();
  const req = new http.IncomingMessage(socket);
  req.method = method;
  req.url = url;
  req.headers = {};
  if (bodyObj !== null) {
    const json = JSON.stringify(bodyObj);
    req.headers['content-type'] = 'application/json';
    req.headers['content-length'] = String(Buffer.byteLength(json));
    req.push(json);
  }
  req.push(null);

  const res = new http.ServerResponse(req);
  const chunks = [];
  res.write = (chunk) => {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    return true;
  };
  let endedResolve;
  const done = new Promise((resolve) => { endedResolve = resolve; });
  const origEnd = res.end.bind(res);
  res.end = (chunk, ...rest) => {
    if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    const out = origEnd(chunk, ...rest);
    endedResolve();
    return out;
  };

  expressApp(req, res);
  await done;
  return {
    status: res.statusCode,
    text: Buffer.concat(chunks).toString('utf8')
  };
}

test('server HTTP: serves index.html, reports /api/health, and blocks sensitive server files', async () => {
  const homeResp = await invokeExpress(app, 'GET', '/');
  assert.equal(homeResp.status, 200);
  assert.ok(homeResp.text.includes('Ar no Preço Certo'));

  const healthResp = await invokeExpress(app, 'GET', '/api/health');
  assert.equal(healthResp.status, 200);
  const health = JSON.parse(healthResp.text);
  assert.equal(health.pix.key, '42298943842');
  assert.equal(health.pix.beneficiary, 'Guilherme Lopes');
  assert.equal(health.pix.price, 19.9);

  // Sensitive backend files must NOT be served statically
  for (const secretPath of ['/server.js', '/db.js', '/auth.js', '/package.json', '/.env']) {
    const r = await invokeExpress(app, 'GET', secretPath);
    assert.equal(r.status, 404, `${secretPath} must return 404`);
  }

  // Unconfigured DB returns 503 gracefully on DB endpoints
  if (!health.dbConfigured) {
    const loginResp = await invokeExpress(app, 'POST', '/api/auth/login', {
      username: 'a',
      password: 'b',
      deviceId: 'dev1'
    });
    assert.equal(loginResp.status, 503);
  }
});

test('pwa: manifest.webmanifest and service-worker.js meet PWABuilder best practices', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.webmanifest'), 'utf8'));
  assert.equal(manifest.dir, 'ltr');
  assert.equal(manifest.lang, 'pt-BR');
  assert.equal(manifest.theme_color, '#0f766e');
  assert.ok(Array.isArray(manifest.display_override) && manifest.display_override.includes('window-controls-overlay'));
  assert.ok(Array.isArray(manifest.scope_extensions) && manifest.scope_extensions.length > 0);
  assert.ok(Array.isArray(manifest.shortcuts) && manifest.shortcuts.length >= 3);
  assert.ok(manifest.launch_handler && manifest.launch_handler.client_mode);
  assert.ok(manifest.share_target && manifest.share_target.params);
  assert.ok(manifest.edge_side_panel && manifest.edge_side_panel.preferred_width);
  assert.equal(manifest.icons.some(i => i.purpose === 'any maskable'), false, 'Icons must separate any and maskable purposes');
  assert.ok(manifest.icons.some(i => i.sizes === '192x192' && i.purpose === 'maskable'));
  assert.ok(manifest.icons.some(i => i.sizes === '512x512' && i.purpose === 'maskable'));

  const sw = fs.readFileSync(path.join(__dirname, '..', 'service-worker.js'), 'utf8');
  assert.ok(sw.includes("addEventListener('sync'"));
  assert.ok(sw.includes("addEventListener('periodicsync'"));
  assert.ok(sw.includes("addEventListener('push'"));
  assert.ok(sw.includes("addEventListener('notificationclick'"));
});
