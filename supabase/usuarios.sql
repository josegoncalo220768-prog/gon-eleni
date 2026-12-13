-- Gon$Eleni — usuários, sessões e dados separados por usuário.
-- Tudo fica no schema "gon" (não exposto pela API pública). O acesso é só pela
-- função public.gon_api, que apenas o servidor (service_role) pode executar.

create schema if not exists gon;
revoke all on schema gon from public;

create table if not exists gon.users (
  id uuid primary key default gen_random_uuid(),
  email text not null unique check (email = lower(email)),
  nome text not null default '',
  status text not null default 'pendente' check (status in ('pendente', 'aprovado', 'bloqueado')),
  is_admin boolean not null default false,
  email_verified boolean not null default false,
  pass_hash text,
  fail_count int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now(),
  verified_at timestamptz,
  approved_at timestamptz,
  last_login_at timestamptz
);

create table if not exists gon.codes (
  id bigserial primary key,
  email text not null,
  code_hash text not null,
  attempts int not null default 0,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at timestamptz
);
create index if not exists codes_email_idx on gon.codes (email, created_at desc);

create table if not exists gon.sessions (
  token_hash text primary key,
  user_id uuid not null references gon.users(id) on delete cascade,
  via_code boolean not null default false,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  last_seen_at timestamptz not null default now()
);
create index if not exists sessions_user_idx on gon.sessions (user_id);

create table if not exists gon.data (
  user_id uuid primary key references gon.users(id) on delete cascade,
  payload jsonb not null,
  version bigint not null default 1,
  updated_at timestamptz not null default now()
);

-- Convite de teste (período em dias, que começa no primeiro acesso)
alter table gon.users add column if not exists invited_at timestamptz;
alter table gon.users add column if not exists trial_days int;
alter table gon.users add column if not exists trial_until timestamptz;

alter table gon.users enable row level security;
alter table gon.codes enable row level security;
alter table gon.sessions enable row level security;
alter table gon.data enable row level security;
revoke all on all tables in schema gon from public;
revoke all on all sequences in schema gon from public;

-- E-mail do administrador
create or replace function gon.admin_email() returns text
language sql immutable as $$ select 'josegoncalo220768@gmail.com'::text $$;

create or replace function gon.err(p_code text, p_status int) returns jsonb
language sql immutable as $$ select jsonb_build_object('ok', false, 'error', p_code, 'status', p_status) $$;

create or replace function gon.hash_text(p text) returns text
language sql immutable set search_path = extensions, pg_temp
as $$ select encode(extensions.digest(p, 'sha256'), 'hex') $$;

create or replace function gon.user_json(u gon.users) returns jsonb
language sql stable as $$
  select jsonb_build_object(
    'id', u.id, 'email', u.email, 'nome', u.nome, 'status', u.status,
    'isAdmin', u.is_admin, 'hasPassword', u.pass_hash is not null,
    'trialUntil', u.trial_until
  )
$$;

-- Cria sessão e devolve o token (só o hash fica guardado)
create or replace function gon.trial_expired(u gon.users) returns boolean
language sql stable as $$ select not u.is_admin and u.trial_until is not null and u.trial_until <= now() $$;

create or replace function gon.new_session(p_user uuid, p_via_code boolean, p_remember boolean) returns text
language plpgsql set search_path = gon, extensions, pg_temp as $$
declare v_token text := encode(extensions.gen_random_bytes(32), 'hex');
begin
  insert into gon.sessions (token_hash, user_id, via_code, expires_at)
  values (gon.hash_text(v_token), p_user, p_via_code,
          now() + case when p_remember then interval '60 days' else interval '1 day' end);
  return v_token;
end $$;

create or replace function gon.api(p_action text, p_body jsonb, p_token text) returns jsonb
language plpgsql
set search_path = gon, extensions, pg_temp
as $$
declare
  b jsonb := coalesce(p_body, '{}'::jsonb);
  v_email text := lower(btrim(coalesce(b->>'email', '')));
  v_nome text := left(btrim(coalesce(b->>'nome', '')), 80);
  v_remember boolean := coalesce((b->>'remember')::boolean, true);
  u gon.users;
  t gon.users;
  s gon.sessions;
  c gon.codes;
  d gon.data;
  v_code text;
  v_token text;
  v_pwd text;
  v_ver bigint;
  v_rows int;
  v_mail jsonb := '[]'::jsonb;
  v_status text;
begin
  -- Sessão (quando enviada)
  if p_token is not null and p_token <> '' then
    select * into s from gon.sessions where token_hash = gon.hash_text(p_token) and expires_at > now();
    if found then
      select * into u from gon.users where id = s.user_id;
      update gon.sessions set last_seen_at = now() where token_hash = s.token_hash;
    end if;
  end if;

  -- ===================== Ações sem sessão =====================
  if p_action = 'send_code' then
    if v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then return gon.err('bad_email', 400); end if;
    delete from gon.codes where expires_at < now() - interval '1 day';
    if exists (select 1 from gon.codes where email = v_email and created_at > now() - interval '60 seconds') then
      return gon.err('too_soon', 429);
    end if;
    if (select count(*) from gon.codes where email = v_email and created_at > now() - interval '1 hour') >= 5 then
      return gon.err('too_many', 429);
    end if;
    select * into t from gon.users where email = v_email;
    if not found then
      if coalesce(b->>'mode', '') <> 'signup' then return gon.err('not_found', 404); end if;
      if length(v_nome) < 2 then return gon.err('bad_name', 400); end if;
      insert into gon.users (email, nome) values (v_email, v_nome) returning * into t;
    elsif not t.email_verified and length(v_nome) >= 2 then
      update gon.users set nome = v_nome where id = t.id returning * into t;
    end if;
    if t.status = 'bloqueado' then return gon.err('blocked', 403); end if;
    v_code := lpad(((('x' || encode(extensions.gen_random_bytes(4), 'hex'))::bit(32)::bigint) % 1000000)::text, 6, '0');
    insert into gon.codes (email, code_hash, expires_at)
    values (v_email, gon.hash_text(v_code || ':' || v_email), now() + interval '15 minutes');
    return jsonb_build_object('ok', true, 'mail', jsonb_build_array(jsonb_build_object(
      'to', v_email,
      'subject', 'Seu código Gon$Eleni: ' || v_code,
      'text', 'Olá ' || coalesce(nullif(t.nome, ''), '') || E',\n\nSeu código de verificação do Gon$Eleni é: ' || v_code ||
              E'\n\nEle vale por 15 minutos. Se você não pediu este código, ignore este e-mail.'
    )));

  elsif p_action = 'verify_code' then
    select * into c from gon.codes
      where email = v_email and used_at is null and expires_at > now()
      order by created_at desc limit 1;
    if not found then return gon.err('code_expired', 400); end if;
    if c.attempts >= 5 then return gon.err('too_many_attempts', 429); end if;
    if c.code_hash <> gon.hash_text(regexp_replace(coalesce(b->>'code', ''), '\D', '', 'g') || ':' || v_email) then
      update gon.codes set attempts = attempts + 1 where id = c.id;
      return gon.err('bad_code', 400);
    end if;
    update gon.codes set used_at = now() where id = c.id;
    select * into t from gon.users where email = v_email;
    if not found then return gon.err('not_found', 404); end if;
    if not t.email_verified then
      if t.email = gon.admin_email() then
        update gon.users set email_verified = true, verified_at = now(), status = 'aprovado', is_admin = true, approved_at = now()
          where id = t.id returning * into t;
      else
        update gon.users set email_verified = true, verified_at = now(),
          trial_until = case when trial_days is not null and trial_until is null then now() + make_interval(days => trial_days) else trial_until end
          where id = t.id returning * into t;
        if t.status = 'pendente' then
          v_mail := jsonb_build_array(jsonb_build_object(
            'to', gon.admin_email(),
            'subject', 'Gon$Eleni: novo pedido de acesso de ' || t.nome,
            'text', t.nome || ' (' || t.email || E') confirmou o e-mail e aguarda sua aprovação.\n\n' ||
                    E'Abra o Gon$Eleni, toque na engrenagem (Configurações) e aprove ou recuse em "Usuários".'
          ));
        end if;
      end if;
    end if;
    if t.status = 'bloqueado' then return gon.err('blocked', 403); end if;
    if gon.trial_expired(t) then return gon.err('trial_expired', 403); end if;
    update gon.users set fail_count = 0, locked_until = null where id = t.id;
    v_token := gon.new_session(t.id, true, v_remember);
    return jsonb_build_object('ok', true, 'token', v_token, 'user', gon.user_json(t), 'mail', v_mail);

  elsif p_action = 'login' then
    select * into t from gon.users where email = v_email;
    if not found or not t.email_verified then return gon.err('bad_credentials', 401); end if;
    if t.locked_until is not null and t.locked_until > now() then return gon.err('locked', 429); end if;
    if t.status = 'bloqueado' then return gon.err('blocked', 403); end if;
    if t.status = 'pendente' then return gon.err('pending', 403); end if;
    if gon.trial_expired(t) then return gon.err('trial_expired', 403); end if;
    if t.pass_hash is null then return gon.err('no_password', 403); end if;
    if extensions.crypt(coalesce(b->>'password', ''), t.pass_hash) <> t.pass_hash then
      update gon.users set
        fail_count = case when fail_count + 1 >= 5 then 0 else fail_count + 1 end,
        locked_until = case when fail_count + 1 >= 5 then now() + interval '15 minutes' else locked_until end
        where id = t.id;
      return gon.err('bad_credentials', 401);
    end if;
    update gon.users set fail_count = 0, locked_until = null, last_login_at = now() where id = t.id returning * into t;
    v_token := gon.new_session(t.id, false, v_remember);
    return jsonb_build_object('ok', true, 'token', v_token, 'user', gon.user_json(t));
  end if;

  -- ===================== Ações com sessão =====================
  if u.id is null then return gon.err('session', 401); end if;
  if u.status = 'bloqueado' then
    delete from gon.sessions where user_id = u.id;
    return gon.err('blocked', 403);
  end if;

  if gon.trial_expired(u) then
    delete from gon.sessions where user_id = u.id;
    return gon.err('trial_expired', 403);
  end if;

  if p_action = 'me' then
    return jsonb_build_object('ok', true, 'user', gon.user_json(u));

  elsif p_action = 'logout' then
    delete from gon.sessions where token_hash = s.token_hash;
    return jsonb_build_object('ok', true);
  end if;

  if u.status <> 'aprovado' then return gon.err('pending', 403); end if;

  if p_action = 'set_password' then
    v_pwd := coalesce(b->>'password', '');
    if length(v_pwd) < 6 then return gon.err('weak_password', 400); end if;
    if u.pass_hash is not null and not s.via_code then
      if extensions.crypt(coalesce(b->>'current', ''), u.pass_hash) <> u.pass_hash then
        return gon.err('bad_current', 401);
      end if;
    end if;
    update gon.users set pass_hash = extensions.crypt(v_pwd, extensions.gen_salt('bf', 10)), last_login_at = now()
      where id = u.id returning * into u;
    delete from gon.sessions where user_id = u.id and token_hash <> s.token_hash;
    update gon.sessions set via_code = false where token_hash = s.token_hash;
    return jsonb_build_object('ok', true, 'user', gon.user_json(u));

  elsif p_action = 'data_get' then
    select * into d from gon.data where user_id = u.id;
    if not found then return jsonb_build_object('ok', true, 'payload', null, 'version', 0); end if;
    return jsonb_build_object('ok', true, 'payload', d.payload, 'version', d.version);

  elsif p_action = 'data_put' then
    if jsonb_typeof(b->'payload') <> 'object' then return gon.err('bad_payload', 400); end if;
    if octet_length((b->'payload')::text) > 5000000 then return gon.err('too_large', 413); end if;
    v_ver := coalesce((b->>'baseVersion')::bigint, 0);
    if v_ver = 0 then
      insert into gon.data (user_id, payload, version) values (u.id, b->'payload', 1)
        on conflict (user_id) do nothing;
      get diagnostics v_rows = row_count;
    else
      update gon.data set payload = b->'payload', version = version + 1, updated_at = now()
        where user_id = u.id and version = v_ver;
      get diagnostics v_rows = row_count;
    end if;
    select * into d from gon.data where user_id = u.id;
    if v_rows = 0 then
      return jsonb_build_object('ok', false, 'error', 'stale', 'status', 409, 'payload', d.payload, 'version', d.version);
    end if;
    return jsonb_build_object('ok', true, 'version', d.version);
  end if;

  -- ===================== Administrador =====================
  if not u.is_admin then return gon.err('forbidden', 403); end if;

  if p_action = 'admin_list' then
    return jsonb_build_object('ok', true, 'users', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', x.id, 'email', x.email, 'nome', x.nome, 'status', x.status, 'isAdmin', x.is_admin,
        'hasPassword', x.pass_hash is not null, 'createdAt', x.created_at,
        'approvedAt', x.approved_at, 'lastLoginAt', x.last_login_at,
        'emailVerified', x.email_verified, 'invitedAt', x.invited_at,
        'trialDays', x.trial_days, 'trialUntil', x.trial_until
      ) order by (x.status = 'pendente') desc, x.created_at desc)
      from gon.users x where x.email_verified or x.invited_at is not null
    ), '[]'::jsonb));

  elsif p_action = 'admin_set' then
    v_status := b->>'status';
    if v_status not in ('aprovado', 'bloqueado', 'pendente') then return gon.err('bad_status', 400); end if;
    select * into t from gon.users where id = (b->>'userId')::uuid;
    if not found then return gon.err('not_found', 404); end if;
    if t.id = u.id then return gon.err('self', 400); end if;
    update gon.users set status = v_status,
      approved_at = case when v_status = 'aprovado' then now() else approved_at end,
      trial_days = case when v_status = 'aprovado' then null else trial_days end,
      trial_until = case when v_status = 'aprovado' then null else trial_until end
      where id = t.id returning * into t;
    if v_status <> 'aprovado' then delete from gon.sessions where user_id = t.id; end if;
    if v_status = 'aprovado' then
      v_mail := jsonb_build_array(jsonb_build_object(
        'to', t.email,
        'subject', 'Gon$Eleni: seu acesso foi liberado',
        'text', 'Olá ' || t.nome || E',\n\nSeu acesso ao Gon$Eleni foi liberado.\n\n' ||
          case when t.pass_hash is null
            then E'Abra o app em https://gon-eleni.onrender.com, toque em "Esqueci a senha / primeiro acesso", digite o seu e-mail e depois o código que vamos enviar, e crie a sua senha.'
            else E'Abra o app em https://gon-eleni.onrender.com e entre com o seu e-mail e senha.' end
      ));
    end if;
    return jsonb_build_object('ok', true, 'mail', v_mail);

  elsif p_action = 'admin_invite' then
    if v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then return gon.err('bad_email', 400); end if;
    if length(v_nome) < 2 then return gon.err('bad_name', 400); end if;
    select * into t from gon.users where email = v_email;
    if found then
      if t.email_verified or t.invited_at is null then return gon.err('exists', 409); end if;
      -- convite ainda não aceito: reenviar
      if t.invited_at > now() - interval '60 seconds' then return gon.err('too_soon', 429); end if;
      update gon.users set nome = v_nome, invited_at = now() where id = t.id returning * into t;
    else
      insert into gon.users (email, nome, status, invited_at, trial_days, approved_at)
      values (v_email, v_nome, 'aprovado', now(), 7, now()) returning * into t;
    end if;
    v_mail := jsonb_build_array(jsonb_build_object(
      'to', t.email,
      'subject', 'Convite: teste o Gon$Eleni por ' || coalesce(t.trial_days, 7) || ' dias',
      'text', 'Olá ' || t.nome || E',\n\n' || u.nome || ' convidou você para testar o Gon$Eleni, um app de controle financeiro pessoal, por ' ||
        coalesce(t.trial_days, 7) || E' dias.\n\nPara começar:\n' ||
        E'1. Abra https://gon-eleni.onrender.com\n' ||
        E'2. Toque em "Esqueci a senha / primeiro acesso"\n' ||
        '3. Digite este e-mail (' || t.email || E') e toque em "Enviar código"\n' ||
        E'4. Digite o código que chegar no seu e-mail e crie a sua senha\n\n' ||
        'O período de teste começa no seu primeiro acesso. Seus lançamentos ficam só com você.'
    ));
    return jsonb_build_object('ok', true, 'mail', v_mail, 'userId', t.id);

  elsif p_action = 'admin_extend' then
    select * into t from gon.users where id = (b->>'userId')::uuid;
    if not found then return gon.err('not_found', 404); end if;
    if t.trial_days is null and t.trial_until is null then return gon.err('no_trial', 400); end if;
    if t.trial_until is null then
      update gon.users set trial_days = trial_days + 7 where id = t.id returning * into t;
    else
      update gon.users set trial_until = greatest(trial_until, now()) + interval '7 days' where id = t.id returning * into t;
    end if;
    return jsonb_build_object('ok', true, 'trialUntil', t.trial_until, 'trialDays', t.trial_days);

  elsif p_action = 'admin_delete' then
    select * into t from gon.users where id = (b->>'userId')::uuid;
    if not found then return gon.err('not_found', 404); end if;
    if t.id = u.id then return gon.err('self', 400); end if;
    delete from gon.codes where email = t.email;
    delete from gon.users where id = t.id;
    return jsonb_build_object('ok', true);
  end if;

  return gon.err('bad_action', 400);
end $$;

-- Porta de entrada única, só para o servidor (service_role)
create or replace function public.gon_api(p_action text, p_body jsonb, p_token text)
returns jsonb language sql security definer
set search_path = gon, extensions, pg_temp
as $$ select gon.api(p_action, p_body, p_token) $$;

revoke all on function public.gon_api(text, jsonb, text) from public;
do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    execute 'revoke all on function public.gon_api(text, jsonb, text) from anon, authenticated';
  end if;
  if exists (select 1 from pg_roles where rolname = 'service_role') then
    execute 'grant execute on function public.gon_api(text, jsonb, text) to service_role';
  end if;
end $$;
