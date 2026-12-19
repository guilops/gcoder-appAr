-- ============================================================================
-- AR NO PREÇO CERTO — SETUP COMPLETO PARA SUPABASE (GITHUB PAGES 100% ESTÁTICO)
-- Cole TODO este arquivo no SQL Editor do seu projeto Supabase e clique em RUN.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto SCHEMA extensions;

-- 1. TABELAS
CREATE TABLE IF NOT EXISTS public.users (
  id BIGSERIAL PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  full_name TEXT NOT NULL DEFAULT '',
  phone TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL DEFAULT 'user', -- 'user' | 'admin'
  plan TEXT NOT NULL DEFAULT 'vitalicio',
  password_hash TEXT NOT NULL,
  must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  activation_code TEXT,
  active_session_id TEXT,
  active_device_id TEXT,
  active_device_label TEXT,
  last_login_at TIMESTAMPTZ,
  last_seen_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.users ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT '';

ALTER TABLE public.users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_users_username_lower ON public.users (LOWER(username));
CREATE INDEX IF NOT EXISTS idx_users_session ON public.users (active_session_id);

CREATE TABLE IF NOT EXISTS public.activation_requests (
  id BIGSERIAL PRIMARY KEY,
  request_code TEXT NOT NULL UNIQUE,
  claim_secret TEXT NOT NULL,
  customer_name TEXT NOT NULL,
  customer_phone TEXT NOT NULL,
  customer_email TEXT NOT NULL DEFAULT '',
  desired_username TEXT NOT NULL DEFAULT '',
  pix_amount NUMERIC(10, 2) NOT NULL DEFAULT 19.90,
  status TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'approved' | 'rejected'
  issued_username TEXT,
  issued_password_enc TEXT,
  approved_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  approved_at TIMESTAMPTZ
);

ALTER TABLE public.activation_requests ADD COLUMN IF NOT EXISTS customer_email TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_activation_requests_status ON public.activation_requests (status, created_at DESC);

CREATE TABLE IF NOT EXISTS public.user_workspaces (
  user_id BIGINT PRIMARY KEY REFERENCES public.users(id) ON DELETE CASCADE,
  perfil JSONB NOT NULL DEFAULT '{}'::jsonb,
  pagamento JSONB NOT NULL DEFAULT '{}'::jsonb,
  servicos JSONB NOT NULL DEFAULT '[]'::jsonb,
  orcamentos JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public.app_secrets (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

INSERT INTO public.app_secrets (key, value)
VALUES ('claim_enc_key', encode(extensions.gen_random_bytes(32), 'hex'))
ON CONFLICT (key) DO NOTHING;

-- 2. SEGURANÇA RLS (Bloqueia leitura/escrita direta nas tabelas pela anon key)
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.activation_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.app_secrets ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.users FROM anon, authenticated;
REVOKE ALL ON TABLE public.activation_requests FROM anon, authenticated;
REVOKE ALL ON TABLE public.user_workspaces FROM anon, authenticated;
REVOKE ALL ON TABLE public.app_secrets FROM anon, authenticated;

-- 3. FUNÇÕES AUXILIARES INTERNAS (não expostas à anon key)
CREATE OR REPLACE FUNCTION public._ar_get_secret()
RETURNS TEXT
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
  SELECT value FROM public.app_secrets WHERE key = 'claim_enc_key' LIMIT 1;
$$;
REVOKE ALL ON FUNCTION public._ar_get_secret() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public._ar_sanitize_user(u public.users)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_online BOOLEAN;
BEGIN
  v_online := (
    u.active_session_id IS NOT NULL
    AND u.last_seen_at IS NOT NULL
    AND u.last_seen_at > NOW() - INTERVAL '30 minutes'
  );
  RETURN jsonb_build_object(
    'id', u.id,
    'username', u.username,
    'fullName', COALESCE(u.full_name, ''),
    'phone', COALESCE(u.phone, ''),
    'email', COALESCE(u.email, ''),
    'role', u.role,
    'plan', COALESCE(u.plan, 'vitalicio'),
    'mustChangePassword', COALESCE(u.must_change_password, FALSE),
    'isActive', u.is_active,
    'activationCode', u.activation_code,
    'isOnline', v_online,
    'hasActiveSession', (u.active_session_id IS NOT NULL),
    'activeDeviceLabel', u.active_device_label,
    'lastLoginAt', u.last_login_at,
    'lastSeenAt', u.last_seen_at,
    'createdAt', u.created_at
  );
END;
$$;
REVOKE ALL ON FUNCTION public._ar_sanitize_user(public.users) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public._ar_gen_password()
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_digits TEXT := '23456789';
  v_upper TEXT := 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  v_lower TEXT := 'abcdefghjkmnpqrstuvwxyz';
  v_res TEXT := 'Ar#';
  v_bytes BYTEA := extensions.gen_random_bytes(8);
  i INT;
BEGIN
  FOR i IN 0..3 LOOP
    v_res := v_res || substr(v_digits, (get_byte(v_bytes, i) % length(v_digits)) + 1, 1);
  END LOOP;
  v_res := v_res || substr(v_upper, (get_byte(v_bytes, 4) % length(v_upper)) + 1, 1);
  v_res := v_res || substr(v_lower, (get_byte(v_bytes, 5) % length(v_lower)) + 1, 1);
  RETURN v_res;
END;
$$;
REVOKE ALL ON FUNCTION public._ar_gen_password() FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public._ar_find_username(p_raw TEXT)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_base TEXT;
  v_cand TEXT;
  v_exists BOOLEAN;
  i INT;
BEGIN
  v_base := regexp_replace(
    lower(translate(COALESCE(NULLIF(trim(p_raw), ''), 'tecnico'),
      'áàâãäéèêëíìîïóòôõöúùûüçÁÀÂÃÄÉÈÊËÍÌÎÏÓÒÔÕÖÚÙÛÜÇ',
      'aaaaaeeeeiiiiooooouuuucAAAAAEEEEIIIIOOOOOUUUUC')),
    '[^a-z0-9]+', '.', 'g'
  );
  v_base := trim(both '.' from v_base);
  IF length(v_base) < 3 THEN v_base := 'tecnico'; END IF;
  v_base := left(v_base, 18);

  SELECT EXISTS(SELECT 1 FROM public.users WHERE LOWER(username) = LOWER(v_base)) INTO v_exists;
  IF NOT v_exists THEN RETURN v_base; END IF;

  FOR i IN 1..25 LOOP
    v_cand := v_base || (10 + (get_byte(extensions.gen_random_bytes(2), 0) % 890))::TEXT;
    SELECT EXISTS(SELECT 1 FROM public.users WHERE LOWER(username) = LOWER(v_cand)) INTO v_exists;
    IF NOT v_exists THEN RETURN v_cand; END IF;
  END LOOP;

  RETURN v_base || '.' || right(extract(epoch FROM clock_timestamp())::BIGINT::TEXT, 4);
END;
$$;
REVOKE ALL ON FUNCTION public._ar_find_username(TEXT) FROM PUBLIC, anon, authenticated;

-- 4. RPCs PÚBLICOS (CHAMADOS PELO FRONTEND NO GITHUB PAGES)

CREATE OR REPLACE FUNCTION public.ar_health()
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin_count INT;
BEGIN
  SELECT COUNT(*)::INT INTO v_admin_count FROM public.users WHERE role = 'admin';
  RETURN jsonb_build_object(
    'ok', TRUE,
    'dbConfigured', TRUE,
    'dbConnected', TRUE,
    'needsAdminSetup', (v_admin_count = 0),
    'sessionLockMinutes', 30,
    'pix', jsonb_build_object(
      'type', 'CPF',
      'key', '42298943842',
      'beneficiary', 'Guilherme Lopes',
      'price', 19.90
    )
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_bootstrap(
  p_username TEXT,
  p_password TEXT,
  p_full_name TEXT DEFAULT 'Guilherme Lopes',
  p_device_id TEXT DEFAULT '',
  p_device_label TEXT DEFAULT 'Navegador'
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin_count INT;
  v_user TEXT := lower(trim(COALESCE(p_username, '')));
  v_pass TEXT := trim(COALESCE(p_password, ''));
  v_dev TEXT := left(COALESCE(NULLIF(trim(p_device_id), ''), encode(extensions.gen_random_bytes(8), 'hex')), 120);
  v_lbl TEXT := left(COALESCE(NULLIF(trim(p_device_label), ''), 'Admin Web'), 120);
  v_token TEXT := 'ar_' || encode(extensions.gen_random_bytes(32), 'hex');
  v_row public.users;
BEGIN
  SELECT COUNT(*)::INT INTO v_admin_count FROM public.users WHERE role = 'admin';
  IF v_admin_count > 0 THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'ADMIN_ALREADY_EXISTS', 'message', 'O administrador já está configurado neste banco.');
  END IF;

  IF v_user !~ '^[a-z0-9._-]{3,32}$' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'error', 'INVALID_USERNAME', 'message', 'Usuário inválido (3-32 caracteres: letras, números, . _ -).');
  END IF;

  IF length(v_pass) < 6 THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'error', 'WEAK_PASSWORD', 'message', 'A senha do admin deve ter pelo menos 6 caracteres.');
  END IF;

  INSERT INTO public.users (
    username, full_name, role, plan, password_hash, is_active,
    active_session_id, active_device_id, active_device_label, last_login_at, last_seen_at
  ) VALUES (
    v_user, COALESCE(NULLIF(trim(p_full_name), ''), 'Guilherme Lopes'), 'admin', 'vitalicio',
    extensions.crypt(v_pass, extensions.gen_salt('bf', 10)), TRUE,
    v_token, v_dev, v_lbl, NOW(), NOW()
  )
  RETURNING * INTO v_row;

  INSERT INTO public.user_workspaces (user_id) VALUES (v_row.id) ON CONFLICT (user_id) DO NOTHING;

  RETURN jsonb_build_object('ok', TRUE, 'token', v_token, 'user', public._ar_sanitize_user(v_row));
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_login(
  p_username TEXT,
  p_password TEXT,
  p_device_id TEXT,
  p_device_label TEXT DEFAULT 'Navegador'
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_user TEXT := lower(trim(COALESCE(p_username, '')));
  v_pass TEXT := COALESCE(p_password, '');
  v_dev TEXT := left(trim(COALESCE(p_device_id, '')), 120);
  v_lbl TEXT := left(COALESCE(NULLIF(trim(p_device_label), ''), 'Navegador'), 120);
  v_row public.users;
  v_token TEXT;
  v_within_lock BOOLEAN;
BEGIN
  IF v_user = '' OR v_pass = '' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'error', 'MISSING_FIELDS', 'message', 'Informe usuário e senha.');
  END IF;
  IF v_dev = '' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'error', 'MISSING_DEVICE', 'message', 'Identificador do dispositivo ausente.');
  END IF;

  SELECT * INTO v_row FROM public.users WHERE LOWER(username) = v_user LIMIT 1;
  IF NOT FOUND OR v_row.password_hash <> extensions.crypt(v_pass, v_row.password_hash) THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 401, 'error', 'INVALID_CREDENTIALS', 'message', 'Usuário ou senha inválidos.');
  END IF;

  IF NOT v_row.is_active THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'ACCOUNT_DISABLED', 'message', 'Esta conta está bloqueada. Fale com o suporte.');
  END IF;

  v_within_lock := (v_row.last_seen_at IS NOT NULL AND v_row.last_seen_at > NOW() - INTERVAL '30 minutes');

  IF v_row.active_session_id IS NOT NULL
     AND v_row.active_device_id IS NOT NULL
     AND v_row.active_device_id <> v_dev
     AND v_within_lock THEN
    RETURN jsonb_build_object(
      'ok', FALSE,
      'status', 409,
      'error', 'SESSION_ACTIVE_ELSEWHERE',
      'message', format('Esta conta já está conectada em outro dispositivo (%s). Para evitar compartilhamento, clique em "Sair" no outro aparelho antes de entrar aqui.', COALESCE(v_row.active_device_label, 'outro aparelho')),
      'activeDevice', COALESCE(v_row.active_device_label, 'Outro dispositivo'),
      'lastSeenAt', v_row.last_seen_at
    );
  END IF;

  v_token := 'ar_' || encode(extensions.gen_random_bytes(32), 'hex');

  UPDATE public.users
  SET active_session_id = v_token,
      active_device_id = v_dev,
      active_device_label = v_lbl,
      last_login_at = NOW(),
      last_seen_at = NOW(),
      updated_at = NOW()
  WHERE id = v_row.id
  RETURNING * INTO v_row;

  RETURN jsonb_build_object('ok', TRUE, 'token', v_token, 'user', public._ar_sanitize_user(v_row));
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_me(p_token TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_row public.users;
BEGIN
  IF COALESCE(trim(p_token), '') = '' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 401, 'error', 'UNAUTHORIZED', 'message', 'Sessão inválida.');
  END IF;

  SELECT * INTO v_row FROM public.users WHERE active_session_id = p_token LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 401, 'error', 'SESSION_INVALIDATED', 'message', 'Sessão encerrada ou desconectada. Faça login novamente.');
  END IF;
  IF NOT v_row.is_active THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'ACCOUNT_DISABLED', 'message', 'Esta conta foi desativada pelo administrador.');
  END IF;

  UPDATE public.users SET last_seen_at = NOW() WHERE id = v_row.id;
  RETURN jsonb_build_object('ok', TRUE, 'user', public._ar_sanitize_user(v_row));
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_heartbeat(p_token TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_row public.users;
BEGIN
  SELECT * INTO v_row FROM public.users WHERE active_session_id = p_token LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 401, 'error', 'SESSION_INVALIDATED', 'message', 'Sessão encerrada ou desconectada.');
  END IF;
  IF NOT v_row.is_active THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'ACCOUNT_DISABLED', 'message', 'Conta desativada.');
  END IF;

  UPDATE public.users SET last_seen_at = NOW() WHERE id = v_row.id;
  RETURN jsonb_build_object('ok', TRUE, 'ts', NOW());
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_logout(p_token TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
BEGIN
  UPDATE public.users
  SET active_session_id = NULL,
      active_device_id = NULL,
      active_device_label = NULL,
      updated_at = NOW()
  WHERE active_session_id = p_token;
  RETURN jsonb_build_object('ok', TRUE);
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_change_password(p_token TEXT, p_new_password TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_user public.users;
  v_pass TEXT := COALESCE(p_new_password, '');
BEGIN
  IF length(v_pass) < 8 THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'A nova senha deve ter pelo menos 8 caracteres.');
  END IF;

  SELECT * INTO v_user FROM public.users WHERE active_session_id = p_token AND is_active = TRUE LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 401, 'error', 'UNAUTHORIZED', 'message', 'Sessão inválida.');
  END IF;

  UPDATE public.users
  SET password_hash = extensions.crypt(v_pass, extensions.gen_salt('bf', 10)),
      must_change_password = FALSE,
      updated_at = NOW()
  WHERE id = v_user.id
  RETURNING * INTO v_user;

  UPDATE public.activation_requests
  SET issued_password_enc = NULL
  WHERE issued_username = v_user.username;

  RETURN jsonb_build_object('ok', TRUE, 'user', public._ar_sanitize_user(v_user));
END;
$$;

-- 5. WORKSPACE NUVEM (PERFIL, PAGAMENTO, SERVIÇOS, ORÇAMENTOS)

CREATE OR REPLACE FUNCTION public.ar_get_workspace(p_token TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_user public.users;
  v_ws public.user_workspaces;
BEGIN
  SELECT * INTO v_user FROM public.users WHERE active_session_id = p_token AND is_active = TRUE LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 401, 'error', 'SESSION_INVALIDATED', 'message', 'Sessão inválida.');
  END IF;

  UPDATE public.users SET last_seen_at = NOW() WHERE id = v_user.id;
  SELECT * INTO v_ws FROM public.user_workspaces WHERE user_id = v_user.id;
  IF NOT FOUND THEN
    INSERT INTO public.user_workspaces (user_id) VALUES (v_user.id) ON CONFLICT (user_id) DO NOTHING;
    RETURN jsonb_build_object('ok', TRUE, 'perfil', '{}'::jsonb, 'pagamento', '{}'::jsonb, 'servicos', '[]'::jsonb, 'orcamentos', '[]'::jsonb);
  END IF;

  RETURN jsonb_build_object(
    'ok', TRUE,
    'perfil', v_ws.perfil,
    'pagamento', v_ws.pagamento,
    'servicos', v_ws.servicos,
    'orcamentos', v_ws.orcamentos,
    'updatedAt', v_ws.updated_at
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_save_workspace(
  p_token TEXT,
  p_perfil JSONB DEFAULT '{}'::jsonb,
  p_pagamento JSONB DEFAULT '{}'::jsonb,
  p_servicos JSONB DEFAULT '[]'::jsonb,
  p_orcamentos JSONB DEFAULT '[]'::jsonb
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_user public.users;
BEGIN
  SELECT * INTO v_user FROM public.users WHERE active_session_id = p_token AND is_active = TRUE LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 401, 'error', 'SESSION_INVALIDATED', 'message', 'Sessão inválida.');
  END IF;

  INSERT INTO public.user_workspaces (user_id, perfil, pagamento, servicos, orcamentos, updated_at)
  VALUES (v_user.id, COALESCE(p_perfil, '{}'::jsonb), COALESCE(p_pagamento, '{}'::jsonb), COALESCE(p_servicos, '[]'::jsonb), COALESCE(p_orcamentos, '[]'::jsonb), NOW())
  ON CONFLICT (user_id) DO UPDATE SET
    perfil = EXCLUDED.perfil,
    pagamento = EXCLUDED.pagamento,
    servicos = EXCLUDED.servicos,
    orcamentos = EXCLUDED.orcamentos,
    updated_at = NOW();

  UPDATE public.users SET last_seen_at = NOW() WHERE id = v_user.id;
  RETURN jsonb_build_object('ok', TRUE);
END;
$$;

-- 6. ATIVAÇÃO AUTOMATIZADA VIA PIX (R$ 19,90 PROMOÇÃO LIMITADA • CPF 42298943842 • GUILHERME LOPES)

DROP FUNCTION IF EXISTS public.ar_create_activation_request(TEXT, TEXT, TEXT);
CREATE OR REPLACE FUNCTION public.ar_create_activation_request(
  p_customer_name TEXT,
  p_customer_phone TEXT,
  p_customer_email TEXT,
  p_desired_username TEXT DEFAULT ''
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_name TEXT := trim(COALESCE(p_customer_name, ''));
  v_phone TEXT := trim(COALESCE(p_customer_phone, ''));
  v_email TEXT := lower(trim(COALESCE(p_customer_email, '')));
  v_desired TEXT := regexp_replace(lower(trim(COALESCE(p_desired_username, ''))), '[^a-z0-9._-]', '', 'g');
  v_chars TEXT := '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
  v_code TEXT;
  v_secret TEXT := encode(extensions.gen_random_bytes(16), 'hex');
  v_bytes BYTEA;
  v_exists BOOLEAN;
  i INT;
  j INT;
BEGIN
  IF length(v_name) < 2 THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Informe seu nome completo.');
  END IF;
  IF length(regexp_replace(v_phone, '\D', '', 'g')) < 10 THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Informe seu WhatsApp com DDD.');
  END IF;
  IF v_email !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Informe um e-mail válido.');
  END IF;
  IF EXISTS(SELECT 1 FROM public.users WHERE LOWER(username) = v_desired OR LOWER(email) = v_email OR regexp_replace(phone, '\D', '', 'g') = regexp_replace(v_phone, '\D', '', 'g')) THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Usuário, e-mail ou WhatsApp já cadastrado.');
  END IF;
  IF EXISTS(SELECT 1 FROM public.activation_requests WHERE status = 'pending' AND ((v_desired <> '' AND LOWER(desired_username) = v_desired) OR LOWER(customer_email) = v_email OR regexp_replace(customer_phone, '\D', '', 'g') = regexp_replace(v_phone, '\D', '', 'g'))) THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Já existe um pedido pendente com estes dados.');
  END IF;

  FOR i IN 1..10 LOOP
    v_bytes := extensions.gen_random_bytes(5);
    v_code := 'AR-';
    FOR j IN 0..4 LOOP
      v_code := v_code || substr(v_chars, (get_byte(v_bytes, j) % length(v_chars)) + 1, 1);
    END LOOP;
    SELECT EXISTS(SELECT 1 FROM public.activation_requests WHERE request_code = v_code) INTO v_exists;
    EXIT WHEN NOT v_exists;
  END LOOP;

  INSERT INTO public.activation_requests (request_code, claim_secret, customer_name, customer_phone, customer_email, desired_username, pix_amount, status)
  VALUES (v_code, v_secret, v_name, v_phone, v_email, v_desired, 19.90, 'pending');

  RETURN jsonb_build_object(
    'ok', TRUE,
    'requestCode', v_code,
    'claimSecret', v_secret,
    'status', 'pending',
    'pixKey', '42298943842',
    'pixBeneficiary', 'Guilherme Lopes',
    'amount', 19.90
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_check_activation_status(
  p_code TEXT,
  p_claim_secret TEXT DEFAULT '',
  p_phone TEXT DEFAULT ''
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_code TEXT := upper(trim(COALESCE(p_code, '')));
  v_secret TEXT := trim(COALESCE(p_claim_secret, ''));
  v_phone_digits TEXT := regexp_replace(COALESCE(p_phone, ''), '\D', '', 'g');
  v_row public.activation_requests;
  v_row_phone TEXT;
  v_enc_key TEXT;
  v_pass TEXT := NULL;
BEGIN
  SELECT * INTO v_row FROM public.activation_requests WHERE UPPER(request_code) = v_code LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 404, 'message', 'Código de ativação não encontrado.');
  END IF;

  v_row_phone := regexp_replace(COALESCE(v_row.customer_phone, ''), '\D', '', 'g');
  IF NOT ((v_secret <> '' AND v_secret = v_row.claim_secret)
          OR (length(v_phone_digits) >= 8 AND right(v_row_phone, 8) = right(v_phone_digits, 8))) THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Informe o mesmo WhatsApp cadastrado neste pedido para consultar.');
  END IF;

  IF v_row.status = 'approved' AND v_row.issued_password_enc IS NOT NULL THEN
    v_enc_key := public._ar_get_secret();
    v_pass := extensions.pgp_sym_decrypt(decode(v_row.issued_password_enc, 'base64'), v_enc_key);
  END IF;

  RETURN jsonb_build_object(
    'ok', TRUE,
    'requestCode', v_row.request_code,
    'status', v_row.status,
    'customerName', v_row.customer_name,
    'createdAt', v_row.created_at,
    'approvedAt', v_row.approved_at,
    'username', v_row.issued_username,
    'password', v_pass
  );
END;
$$;

-- 7. FUNÇÕES DO PAINEL ADMIN (EXCLUSIVO PARA ROLE = 'admin')

CREATE OR REPLACE FUNCTION public.ar_admin_overview(p_token TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
  v_total INT;
  v_active INT;
  v_online INT;
  v_pending INT;
  v_approved INT;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'FORBIDDEN', 'message', 'Acesso restrito ao administrador.');
  END IF;

  SELECT
    COUNT(*) FILTER (WHERE role = 'user')::INT,
    COUNT(*) FILTER (WHERE role = 'user' AND is_active = TRUE)::INT,
    COUNT(*) FILTER (WHERE active_session_id IS NOT NULL AND last_seen_at > NOW() - INTERVAL '30 minutes')::INT
  INTO v_total, v_active, v_online
  FROM public.users;

  SELECT
    COUNT(*) FILTER (WHERE status = 'pending')::INT,
    COUNT(*) FILTER (WHERE status = 'approved')::INT
  INTO v_pending, v_approved
  FROM public.activation_requests;

  RETURN jsonb_build_object(
    'ok', TRUE,
    'totalCustomers', v_total,
    'activeCustomers', v_active,
    'onlineNow', v_online,
    'pendingRequests', v_pending,
    'approvedRequests', v_approved,
    'estimatedRevenue', ROUND((v_total * 19.90)::NUMERIC, 2),
    'sessionLockMinutes', 30
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_requests(p_token TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
  v_enc_key TEXT;
  v_items JSONB;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'FORBIDDEN', 'message', 'Acesso restrito ao administrador.');
  END IF;

  v_enc_key := public._ar_get_secret();

  SELECT COALESCE(jsonb_agg(item), '[]'::jsonb) INTO v_items
  FROM (
    SELECT jsonb_build_object(
      'id', r.id,
      'requestCode', r.request_code,
      'customerName', r.customer_name,
      'customerPhone', r.customer_phone,
      'customerEmail', r.customer_email,
      'desiredUsername', r.desired_username,
      'pixAmount', r.pix_amount,
      'status', r.status,
      'issuedUsername', r.issued_username,
      'issuedPassword', CASE WHEN r.issued_password_enc IS NOT NULL THEN extensions.pgp_sym_decrypt(decode(r.issued_password_enc, 'base64'), v_enc_key) ELSE NULL END,
      'approvedBy', r.approved_by,
      'createdAt', r.created_at,
      'approvedAt', r.approved_at
    ) AS item
    FROM public.activation_requests r
    ORDER BY CASE WHEN r.status = 'pending' THEN 0 ELSE 1 END, r.created_at DESC
    LIMIT 100
  ) sub;

  RETURN jsonb_build_object('ok', TRUE, 'requests', v_items);
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_approve_request(
  p_token TEXT,
  p_req_id BIGINT,
  p_username TEXT DEFAULT '',
  p_password TEXT DEFAULT ''
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
  v_req public.activation_requests;
  v_enc_key TEXT;
  v_final_user TEXT;
  v_final_pass TEXT;
  v_custom_user TEXT := lower(trim(COALESCE(p_username, '')));
  v_custom_pass TEXT := trim(COALESCE(p_password, ''));
  v_new_user public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'FORBIDDEN', 'message', 'Acesso restrito ao administrador.');
  END IF;

  SELECT * INTO v_req FROM public.activation_requests WHERE id = p_req_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 404, 'message', 'Pedido não encontrado.');
  END IF;

  v_enc_key := public._ar_get_secret();

  IF v_req.status = 'approved' AND v_req.issued_username IS NOT NULL THEN
    RETURN jsonb_build_object(
      'ok', TRUE,
      'alreadyApproved', TRUE,
      'requestCode', v_req.request_code,
      'credentials', jsonb_build_object(
        'username', v_req.issued_username,
        'password', CASE WHEN v_req.issued_password_enc IS NOT NULL THEN extensions.pgp_sym_decrypt(decode(v_req.issued_password_enc, 'base64'), v_enc_key) ELSE '' END
      )
    );
  END IF;

  IF v_custom_user <> '' THEN
    IF v_custom_user !~ '^[a-z0-9._-]{3,32}$' THEN
      RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Usuário inválido.');
    END IF;
    IF EXISTS(SELECT 1 FROM public.users WHERE LOWER(username) = v_custom_user) THEN
      RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Este usuário já está em uso.');
    END IF;
    v_final_user := v_custom_user;
  ELSE
    v_final_user := public._ar_find_username(COALESCE(NULLIF(v_req.desired_username, ''), v_req.customer_name));
  END IF;

  IF length(v_custom_pass) >= 4 THEN
    v_final_pass := v_custom_pass;
  ELSE
    v_final_pass := public._ar_gen_password();
  END IF;

  INSERT INTO public.users (username, full_name, phone, email, role, plan, password_hash, must_change_password, is_active, activation_code)
  VALUES (
    v_final_user, v_req.customer_name, v_req.customer_phone, v_req.customer_email, 'user', 'vitalicio',
    extensions.crypt(v_final_pass, extensions.gen_salt('bf', 10)), TRUE, TRUE, v_req.request_code
  )
  RETURNING * INTO v_new_user;

  INSERT INTO public.user_workspaces (user_id) VALUES (v_new_user.id) ON CONFLICT (user_id) DO NOTHING;

  UPDATE public.activation_requests
  SET status = 'approved',
      issued_username = v_final_user,
      issued_password_enc = encode(extensions.pgp_sym_encrypt(v_final_pass, v_enc_key), 'base64'),
      approved_by = v_admin.username,
      approved_at = NOW()
  WHERE id = v_req.id;

  RETURN jsonb_build_object(
    'ok', TRUE,
    'requestCode', v_req.request_code,
    'user', public._ar_sanitize_user(v_new_user),
    'credentials', jsonb_build_object('username', v_final_user, 'password', v_final_pass)
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_reject_request(p_token TEXT, p_req_id BIGINT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.');
  END IF;
  UPDATE public.activation_requests SET status = 'rejected', approved_by = v_admin.username WHERE id = p_req_id AND status = 'pending';
  RETURN jsonb_build_object('ok', TRUE);
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_users(p_token TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
  v_users JSONB;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.');
  END IF;

  SELECT COALESCE(jsonb_agg(public._ar_sanitize_user(u) ORDER BY u.role DESC, u.created_at DESC), '[]'::jsonb)
  INTO v_users
  FROM public.users u;

  RETURN jsonb_build_object('ok', TRUE, 'users', v_users);
END;
$$;

DROP FUNCTION IF EXISTS public.ar_admin_create_user(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT);
CREATE OR REPLACE FUNCTION public.ar_admin_create_user(
  p_token TEXT,
  p_full_name TEXT,
  p_phone TEXT DEFAULT '',
  p_email TEXT DEFAULT '',
  p_username TEXT DEFAULT '',
  p_password TEXT DEFAULT '',
  p_role TEXT DEFAULT 'user'
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
  v_name TEXT := trim(COALESCE(p_full_name, ''));
  v_email TEXT := lower(trim(COALESCE(p_email, '')));
  v_raw_user TEXT := lower(trim(COALESCE(p_username, '')));
  v_raw_pass TEXT := trim(COALESCE(p_password, ''));
  v_final_user TEXT;
  v_final_pass TEXT;
  v_role TEXT := CASE WHEN p_role = 'admin' THEN 'admin' ELSE 'user' END;
  v_new public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.');
  END IF;
  IF v_name = '' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Informe o nome do cliente.');
  END IF;

  IF length(regexp_replace(COALESCE(p_phone, ''), '\D', '', 'g')) < 10 OR v_email !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'WhatsApp ou e-mail inválido.');
  END IF;
  v_final_user := CASE WHEN v_raw_user <> '' THEN v_raw_user ELSE public._ar_find_username(v_name) END;
  IF v_final_user !~ '^[a-z0-9._-]{3,32}$' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Usuário inválido (3-32 caracteres: letras, números, . _ -).');
  END IF;
  IF EXISTS(SELECT 1 FROM public.users WHERE LOWER(username) = v_final_user OR LOWER(email) = v_email OR regexp_replace(phone, '\D', '', 'g') = regexp_replace(p_phone, '\D', '', 'g')) THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Este nome de usuário já existe.');
  END IF;

  v_final_pass := CASE WHEN length(v_raw_pass) >= 4 THEN v_raw_pass ELSE public._ar_gen_password() END;

  INSERT INTO public.users (username, full_name, phone, email, role, plan, password_hash, must_change_password, is_active)
  VALUES (v_final_user, v_name, trim(COALESCE(p_phone, '')), v_email, v_role, 'vitalicio', extensions.crypt(v_final_pass, extensions.gen_salt('bf', 10)), TRUE, TRUE)
  RETURNING * INTO v_new;

  INSERT INTO public.user_workspaces (user_id) VALUES (v_new.id) ON CONFLICT (user_id) DO NOTHING;

  RETURN jsonb_build_object('ok', TRUE, 'user', public._ar_sanitize_user(v_new), 'credentials', jsonb_build_object('username', v_final_user, 'password', v_final_pass));
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_update_user(
  p_token TEXT,
  p_user_id BIGINT,
  p_full_name TEXT,
  p_username TEXT,
  p_phone TEXT,
  p_email TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
  v_name TEXT := trim(COALESCE(p_full_name, ''));
  v_user TEXT := lower(trim(COALESCE(p_username, '')));
  v_phone TEXT := regexp_replace(COALESCE(p_phone, ''), '\D', '', 'g');
  v_email TEXT := lower(trim(COALESCE(p_email, '')));
  v_updated public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.'); END IF;
  IF v_name = '' OR v_user !~ '^[a-z0-9._-]{3,32}$' OR length(v_phone) < 10 OR v_email !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Dados inválidos.');
  END IF;
  IF EXISTS(SELECT 1 FROM public.users WHERE id <> p_user_id AND (LOWER(username) = v_user OR LOWER(email) = v_email OR regexp_replace(phone, '\D', '', 'g') = v_phone)) THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Usuário, e-mail ou WhatsApp já cadastrado.');
  END IF;
  UPDATE public.users SET full_name = v_name, username = v_user, phone = v_phone, email = v_email, updated_at = NOW()
  WHERE id = p_user_id RETURNING * INTO v_updated;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', FALSE, 'status', 404, 'message', 'Usuário não encontrado.'); END IF;
  RETURN jsonb_build_object('ok', TRUE, 'user', public._ar_sanitize_user(v_updated));
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_disconnect_user(p_token TEXT, p_user_id BIGINT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.');
  END IF;

  UPDATE public.users
  SET active_session_id = NULL, active_device_id = NULL, active_device_label = NULL, updated_at = NOW()
  WHERE id = p_user_id;

  RETURN jsonb_build_object('ok', TRUE);
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_reset_password(p_token TEXT, p_user_id BIGINT, p_password TEXT DEFAULT '')
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
  v_pass TEXT := trim(COALESCE(p_password, ''));
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.');
  END IF;

  IF length(v_pass) < 4 THEN
    v_pass := public._ar_gen_password();
  END IF;

  UPDATE public.users
  SET password_hash = extensions.crypt(v_pass, extensions.gen_salt('bf', 10)),
      must_change_password = TRUE,
      active_session_id = NULL, active_device_id = NULL, active_device_label = NULL, updated_at = NOW()
  WHERE id = p_user_id;

  RETURN jsonb_build_object('ok', TRUE, 'password', v_pass);
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_toggle_active(p_token TEXT, p_user_id BIGINT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
  v_row public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.');
  END IF;
  IF p_user_id = v_admin.id THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Você não pode bloquear sua própria conta admin.');
  END IF;

  UPDATE public.users
  SET is_active = NOT is_active,
      active_session_id = CASE WHEN is_active THEN NULL ELSE active_session_id END,
      active_device_id = CASE WHEN is_active THEN NULL ELSE active_device_id END,
      updated_at = NOW()
  WHERE id = p_user_id
  RETURNING * INTO v_row;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 404, 'message', 'Usuário não encontrado.');
  END IF;

  RETURN jsonb_build_object('ok', TRUE, 'user', public._ar_sanitize_user(v_row));
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_delete_user(p_token TEXT, p_user_id BIGINT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_admin public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.');
  END IF;
  IF p_user_id = v_admin.id THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Você não pode excluir sua própria conta admin.');
  END IF;

  DELETE FROM public.users WHERE id = p_user_id;
  RETURN jsonb_build_object('ok', TRUE);
END;
$$;

-- 8. PERMISSÕES DE EXECUÇÃO SOMENTE NAS RPCs PÚBLICAS
REVOKE EXECUTE ON FUNCTION public.ar_health() FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_bootstrap(TEXT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_login(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_me(TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_heartbeat(TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_change_password(TEXT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_logout(TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_get_workspace(TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_save_workspace(TEXT, JSONB, JSONB, JSONB, JSONB) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_create_activation_request(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_check_activation_status(TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_overview(TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_requests(TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_approve_request(TEXT, BIGINT, TEXT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_reject_request(TEXT, BIGINT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_users(TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_create_user(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_update_user(TEXT, BIGINT, TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_disconnect_user(TEXT, BIGINT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_reset_password(TEXT, BIGINT, TEXT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_toggle_active(TEXT, BIGINT) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.ar_admin_delete_user(TEXT, BIGINT) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.ar_health() TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_bootstrap(TEXT, TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_login(TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_me(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_heartbeat(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_change_password(TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_logout(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_get_workspace(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_save_workspace(TEXT, JSONB, JSONB, JSONB, JSONB) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_create_activation_request(TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_check_activation_status(TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_overview(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_requests(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_approve_request(TEXT, BIGINT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_reject_request(TEXT, BIGINT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_users(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_create_user(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_update_user(TEXT, BIGINT, TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_disconnect_user(TEXT, BIGINT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_reset_password(TEXT, BIGINT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_toggle_active(TEXT, BIGINT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_delete_user(TEXT, BIGINT) TO anon, authenticated;
