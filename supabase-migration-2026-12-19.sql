-- MIGRATION INCREMENTAL - AR NO PRECO CERTO
-- Execute somente depois de ja existir o schema principal.
-- Esta migration nao apaga tabelas nem dados.

BEGIN;

ALTER TABLE public.users
  ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE public.activation_requests
  ADD COLUMN IF NOT EXISTS customer_email TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_users_email_lower ON public.users (LOWER(email));

CREATE OR REPLACE FUNCTION public._ar_sanitize_user(u public.users)
RETURNS JSONB
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE v_online BOOLEAN;
BEGIN
  v_online := (u.active_session_id IS NOT NULL AND u.last_seen_at IS NOT NULL
    AND u.last_seen_at > NOW() - INTERVAL '30 minutes');
  RETURN jsonb_build_object(
    'id', u.id, 'username', u.username,
    'fullName', COALESCE(u.full_name, ''), 'phone', COALESCE(u.phone, ''),
    'email', COALESCE(u.email, ''), 'role', u.role,
    'plan', COALESCE(u.plan, 'vitalicio'),
    'mustChangePassword', COALESCE(u.must_change_password, FALSE),
    'isActive', u.is_active, 'activationCode', u.activation_code,
    'isOnline', v_online, 'hasActiveSession', (u.active_session_id IS NOT NULL),
    'activeDeviceLabel', u.active_device_label, 'lastLoginAt', u.last_login_at,
    'lastSeenAt', u.last_seen_at, 'createdAt', u.created_at
  );
END;
$$;

DROP FUNCTION IF EXISTS public.ar_create_activation_request(TEXT, TEXT, TEXT);
CREATE OR REPLACE FUNCTION public.ar_create_activation_request(
  p_customer_name TEXT, p_customer_phone TEXT, p_customer_email TEXT,
  p_desired_username TEXT DEFAULT ''
)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, extensions, pg_temp AS $$
DECLARE
  v_name TEXT := trim(COALESCE(p_customer_name, ''));
  v_phone TEXT := trim(COALESCE(p_customer_phone, ''));
  v_email TEXT := lower(trim(COALESCE(p_customer_email, '')));
  v_desired TEXT := regexp_replace(lower(trim(COALESCE(p_desired_username, ''))), '[^a-z0-9._-]', '', 'g');
  v_chars TEXT := '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
  v_code TEXT; v_secret TEXT := encode(extensions.gen_random_bytes(16), 'hex');
  v_bytes BYTEA; v_exists BOOLEAN; i INT; j INT;
BEGIN
  IF length(v_name) < 2 THEN RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Informe seu nome completo.'); END IF;
  IF length(regexp_replace(v_phone, '\D', '', 'g')) < 10 THEN RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Informe seu WhatsApp com DDD.'); END IF;
  IF v_email !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' THEN RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Informe um e-mail valido.'); END IF;
  IF EXISTS (SELECT 1 FROM public.users WHERE LOWER(username) = v_desired OR LOWER(email) = v_email OR regexp_replace(phone, '\D', '', 'g') = regexp_replace(v_phone, '\D', '', 'g')) THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Usuario, e-mail ou WhatsApp ja cadastrado.');
  END IF;
  IF EXISTS (SELECT 1 FROM public.activation_requests WHERE status = 'pending' AND ((v_desired <> '' AND LOWER(desired_username) = v_desired) OR LOWER(customer_email) = v_email OR regexp_replace(customer_phone, '\D', '', 'g') = regexp_replace(v_phone, '\D', '', 'g'))) THEN
    RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Ja existe um pedido pendente com estes dados.');
  END IF;
  FOR i IN 1..10 LOOP
    v_bytes := extensions.gen_random_bytes(5); v_code := 'AR-';
    FOR j IN 0..4 LOOP v_code := v_code || substr(v_chars, (get_byte(v_bytes, j) % length(v_chars)) + 1, 1); END LOOP;
    SELECT EXISTS (SELECT 1 FROM public.activation_requests WHERE request_code = v_code) INTO v_exists;
    EXIT WHEN NOT v_exists;
  END LOOP;
  INSERT INTO public.activation_requests (request_code, claim_secret, customer_name, customer_phone, customer_email, desired_username, pix_amount, status)
  VALUES (v_code, v_secret, v_name, v_phone, v_email, v_desired, 19.90, 'pending');
  RETURN jsonb_build_object('ok', TRUE, 'requestCode', v_code, 'claimSecret', v_secret, 'status', 'pending', 'pixKey', '42298943842', 'pixBeneficiary', 'Guilherme Lopes', 'amount', 19.90);
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_requests(p_token TEXT)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, extensions, pg_temp AS $$
DECLARE v_admin public.users; v_enc_key TEXT; v_items JSONB;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'FORBIDDEN', 'message', 'Acesso restrito ao administrador.'); END IF;
  v_enc_key := public._ar_get_secret();
  SELECT COALESCE(jsonb_agg(item), '[]'::jsonb) INTO v_items FROM (
    SELECT jsonb_build_object('id', r.id, 'requestCode', r.request_code, 'customerName', r.customer_name,
      'customerPhone', r.customer_phone, 'customerEmail', r.customer_email, 'desiredUsername', r.desired_username,
      'pixAmount', r.pix_amount, 'status', r.status, 'issuedUsername', r.issued_username,
      'issuedPassword', CASE WHEN r.issued_password_enc IS NOT NULL THEN extensions.pgp_sym_decrypt(decode(r.issued_password_enc, 'base64'), v_enc_key) ELSE NULL END,
      'approvedBy', r.approved_by, 'createdAt', r.created_at, 'approvedAt', r.approved_at) AS item
    FROM public.activation_requests r
    ORDER BY CASE WHEN r.status = 'pending' THEN 0 ELSE 1 END, r.created_at DESC LIMIT 100
  ) sub;
  RETURN jsonb_build_object('ok', TRUE, 'requests', v_items);
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_approve_request(p_token TEXT, p_req_id BIGINT, p_username TEXT DEFAULT '', p_password TEXT DEFAULT '')
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, extensions, pg_temp AS $$
DECLARE v_admin public.users; v_req public.activation_requests; v_enc_key TEXT; v_final_user TEXT; v_final_pass TEXT; v_custom_user TEXT := lower(trim(COALESCE(p_username, ''))); v_custom_pass TEXT := trim(COALESCE(p_password, '')); v_new_user public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'error', 'FORBIDDEN', 'message', 'Acesso restrito ao administrador.'); END IF;
  SELECT * INTO v_req FROM public.activation_requests WHERE id = p_req_id FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', FALSE, 'status', 404, 'message', 'Pedido nao encontrado.'); END IF;
  v_enc_key := public._ar_get_secret();
  IF v_req.status = 'approved' AND v_req.issued_username IS NOT NULL THEN
    RETURN jsonb_build_object('ok', TRUE, 'alreadyApproved', TRUE, 'requestCode', v_req.request_code,
      'credentials', jsonb_build_object('username', v_req.issued_username, 'password', CASE WHEN v_req.issued_password_enc IS NOT NULL THEN extensions.pgp_sym_decrypt(decode(v_req.issued_password_enc, 'base64'), v_enc_key) ELSE '' END));
  END IF;
  IF v_custom_user <> '' THEN
    IF v_custom_user !~ '^[a-z0-9._-]{3,32}$' THEN RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Usuario invalido.'); END IF;
    IF EXISTS (SELECT 1 FROM public.users WHERE LOWER(username) = v_custom_user) THEN RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Este usuario ja esta em uso.'); END IF;
    v_final_user := v_custom_user;
  ELSE v_final_user := public._ar_find_username(COALESCE(NULLIF(v_req.desired_username, ''), v_req.customer_name)); END IF;
  v_final_pass := CASE WHEN length(v_custom_pass) >= 4 THEN v_custom_pass ELSE public._ar_gen_password() END;
  INSERT INTO public.users (username, full_name, phone, email, role, plan, password_hash, must_change_password, is_active, activation_code)
  VALUES (v_final_user, v_req.customer_name, v_req.customer_phone, v_req.customer_email, 'user', 'vitalicio', extensions.crypt(v_final_pass, extensions.gen_salt('bf', 10)), TRUE, TRUE, v_req.request_code) RETURNING * INTO v_new_user;
  INSERT INTO public.user_workspaces (user_id) VALUES (v_new_user.id) ON CONFLICT (user_id) DO NOTHING;
  UPDATE public.activation_requests SET status = 'approved', issued_username = v_final_user, issued_password_enc = encode(extensions.pgp_sym_encrypt(v_final_pass, v_enc_key), 'base64'), approved_by = v_admin.username, approved_at = NOW() WHERE id = v_req.id;
  RETURN jsonb_build_object('ok', TRUE, 'requestCode', v_req.request_code, 'user', public._ar_sanitize_user(v_new_user), 'credentials', jsonb_build_object('username', v_final_user, 'password', v_final_pass));
END;
$$;

DROP FUNCTION IF EXISTS public.ar_admin_create_user(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT);
CREATE OR REPLACE FUNCTION public.ar_admin_create_user(p_token TEXT, p_full_name TEXT, p_phone TEXT DEFAULT '', p_email TEXT DEFAULT '', p_username TEXT DEFAULT '', p_password TEXT DEFAULT '', p_role TEXT DEFAULT 'user')
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, extensions, pg_temp AS $$
DECLARE v_admin public.users; v_name TEXT := trim(COALESCE(p_full_name, '')); v_email TEXT := lower(trim(COALESCE(p_email, ''))); v_raw_user TEXT := lower(trim(COALESCE(p_username, ''))); v_raw_pass TEXT := trim(COALESCE(p_password, '')); v_final_user TEXT; v_final_pass TEXT; v_role TEXT := CASE WHEN p_role = 'admin' THEN 'admin' ELSE 'user' END; v_new public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.'); END IF;
  IF v_name = '' THEN RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Informe o nome do cliente.'); END IF;
  IF length(regexp_replace(COALESCE(p_phone, ''), '\D', '', 'g')) < 10 OR v_email !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' THEN RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'WhatsApp ou e-mail invalido.'); END IF;
  v_final_user := CASE WHEN v_raw_user <> '' THEN v_raw_user ELSE public._ar_find_username(v_name) END;
  IF v_final_user !~ '^[a-z0-9._-]{3,32}$' THEN RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Usuario invalido.'); END IF;
  IF EXISTS (SELECT 1 FROM public.users WHERE LOWER(username) = v_final_user OR LOWER(email) = v_email OR regexp_replace(phone, '\D', '', 'g') = regexp_replace(p_phone, '\D', '', 'g')) THEN RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Usuario, e-mail ou WhatsApp ja cadastrado.'); END IF;
  v_final_pass := CASE WHEN length(v_raw_pass) >= 4 THEN v_raw_pass ELSE public._ar_gen_password() END;
  INSERT INTO public.users (username, full_name, phone, email, role, plan, password_hash, must_change_password, is_active)
  VALUES (v_final_user, v_name, trim(COALESCE(p_phone, '')), v_email, v_role, 'vitalicio', extensions.crypt(v_final_pass, extensions.gen_salt('bf', 10)), TRUE, TRUE) RETURNING * INTO v_new;
  INSERT INTO public.user_workspaces (user_id) VALUES (v_new.id) ON CONFLICT (user_id) DO NOTHING;
  RETURN jsonb_build_object('ok', TRUE, 'user', public._ar_sanitize_user(v_new), 'credentials', jsonb_build_object('username', v_final_user, 'password', v_final_pass));
END;
$$;

CREATE OR REPLACE FUNCTION public.ar_admin_update_user(p_token TEXT, p_user_id BIGINT, p_full_name TEXT, p_username TEXT, p_phone TEXT, p_email TEXT)
RETURNS JSONB LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, extensions, pg_temp AS $$
DECLARE v_admin public.users; v_name TEXT := trim(COALESCE(p_full_name, '')); v_user TEXT := lower(trim(COALESCE(p_username, ''))); v_phone TEXT := regexp_replace(COALESCE(p_phone, ''), '\D', '', 'g'); v_email TEXT := lower(trim(COALESCE(p_email, ''))); v_updated public.users;
BEGIN
  SELECT * INTO v_admin FROM public.users WHERE active_session_id = p_token AND is_active = TRUE AND role = 'admin' LIMIT 1;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', FALSE, 'status', 403, 'message', 'Acesso restrito.'); END IF;
  IF v_name = '' OR v_user !~ '^[a-z0-9._-]{3,32}$' OR length(v_phone) < 10 OR v_email !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' THEN RETURN jsonb_build_object('ok', FALSE, 'status', 400, 'message', 'Dados invalidos.'); END IF;
  IF EXISTS (SELECT 1 FROM public.users WHERE id <> p_user_id AND (LOWER(username) = v_user OR LOWER(email) = v_email OR regexp_replace(phone, '\D', '', 'g') = v_phone)) THEN RETURN jsonb_build_object('ok', FALSE, 'status', 409, 'message', 'Usuario, e-mail ou WhatsApp ja cadastrado.'); END IF;
  UPDATE public.users SET full_name = v_name, username = v_user, phone = v_phone, email = v_email, updated_at = NOW() WHERE id = p_user_id RETURNING * INTO v_updated;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', FALSE, 'status', 404, 'message', 'Usuario nao encontrado.'); END IF;
  RETURN jsonb_build_object('ok', TRUE, 'user', public._ar_sanitize_user(v_updated));
END;
$$;

REVOKE ALL ON FUNCTION public._ar_sanitize_user(public.users) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_create_activation_request(TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_requests(TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_approve_request(TEXT, BIGINT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_create_user(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ar_admin_update_user(TEXT, BIGINT, TEXT, TEXT, TEXT, TEXT) TO anon, authenticated;

COMMIT;
