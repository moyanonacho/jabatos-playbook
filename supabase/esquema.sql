-- Playbook Jabatos compartido: registro de accesos y bloqueo de jugadores.
-- La web pública no lleva el playbook: se entrega desde aquí solo a quien da su nombre
-- y el código del equipo, y no está bloqueado. Nadie puede leer estas tablas directamente;
-- todo pasa por las funciones de abajo. El panel de control solo funciona para los admins.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.pb_ajustes (
  id int primary key default 1 check (id = 1),
  clave_hash text not null,
  html text not null default '',
  actualizado timestamptz not null default now()
);
create table if not exists public.pb_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  caduca timestamptz                 -- vacío = para siempre; con fecha = cuenta de prueba temporal
);
alter table public.pb_admins add column if not exists caduca timestamptz;
-- Códigos de prueba para revisar la web sin conocer el código real. Caducan solos.
create table if not exists public.pb_claves_prueba (
  id bigserial primary key,
  clave_hash text not null,
  caduca timestamptz not null
);
create table if not exists public.pb_jugadores (
  clave text primary key,            -- nombre normalizado (sin tildes ni mayúsculas)
  nombre text not null,              -- como lo escribió la primera vez
  bloqueado boolean not null default false,
  creado timestamptz not null default now()
);
create table if not exists public.pb_sesiones (
  token uuid primary key default gen_random_uuid(),
  jugador text not null references public.pb_jugadores(clave) on delete cascade on update cascade,
  creada timestamptz not null default now(),
  caduca timestamptz not null
);
create table if not exists public.pb_accesos (
  id bigserial primary key,
  jugador text not null,
  nombre text not null,
  fecha timestamptz not null default now(),
  resultado text not null,           -- 'entra' o 'bloqueado'
  dispositivo text,
  posicion text                      -- la que eligió al entrar (E, N, T, J, M, W, D, CBF, CBD, FS, WS u OTRA)
);
alter table public.pb_accesos add column if not exists posicion text;
create index if not exists pb_accesos_jugador on public.pb_accesos (jugador, fecha desc);
create table if not exists public.pb_fallos (
  id bigserial primary key,
  fecha timestamptz not null default now()
);

alter table public.pb_ajustes enable row level security;
alter table public.pb_admins enable row level security;
alter table public.pb_jugadores enable row level security;
alter table public.pb_sesiones enable row level security;
alter table public.pb_accesos enable row level security;
alter table public.pb_fallos enable row level security;
alter table public.pb_claves_prueba enable row level security;
revoke all on public.pb_ajustes, public.pb_admins, public.pb_jugadores, public.pb_sesiones, public.pb_accesos, public.pb_fallos, public.pb_claves_prueba from anon, authenticated;

-- «Álvaro  Pérez» y «alvaro perez» son el mismo jugador.
create or replace function public.pb_norm(t text) returns text
language sql immutable set search_path = public
as $$
  select regexp_replace(lower(translate(trim(coalesce(t, '')),
    'ÁÀÄÂÉÈËÊÍÌÏÎÓÒÖÔÚÙÜÛÑÇáàäâéèëêíìïîóòöôúùüûñç',
    'AAAAEEEEIIIIOOOOUUUUNCaaaaeeeeiiiioooouuuunc')), '\s+', ' ', 'g')
$$;

create or replace function public.pb_es_admin() returns boolean
language sql stable security definer set search_path = public
as $$ select exists (select 1 from public.pb_admins where user_id = auth.uid() and (caduca is null or caduca > now())) $$;

-- Entrada de un jugador: nombre y apellido + posición + código del equipo. Devuelve un pase válido 2 horas.
drop function if exists public.pb_entrar(text, text, text);
create or replace function public.pb_entrar(p_nombre text, p_clave text, p_dispositivo text default null, p_posicion text default null)
returns jsonb
language plpgsql security definer set search_path = public, extensions
as $$
declare
  n text := regexp_replace(trim(coalesce(p_nombre, '')), '\s+', ' ', 'g');
  k text := public.pb_norm(p_nombre);
  h text;
  j public.pb_jugadores;
  s public.pb_sesiones;
begin
  if length(n) < 5 or length(n) > 40 or position(' ' in n) = 0 then
    return jsonb_build_object('error', 'nombre');
  end if;
  if p_posicion is null or p_posicion not in ('E','N','T','J','M','W','D','CBF','CBD','FS','WS','OTRA') then
    return jsonb_build_object('error', 'posicion');
  end if;
  if (select count(*) from public.pb_fallos where fecha > now() - interval '10 minutes') >= 30 then
    return jsonb_build_object('error', 'espera');
  end if;
  select clave_hash into h from public.pb_ajustes where id = 1;
  if p_clave is null or ((h is null or crypt(p_clave, h) <> h) and not exists (
       select 1 from public.pb_claves_prueba c where c.caduca > now() and crypt(p_clave, c.clave_hash) = c.clave_hash)) then
    insert into public.pb_fallos default values;
    delete from public.pb_fallos where fecha < now() - interval '1 day';
    return jsonb_build_object('error', 'clave');
  end if;

  insert into public.pb_jugadores (clave, nombre) values (k, n) on conflict (clave) do nothing;
  select * into j from public.pb_jugadores where clave = k;
  insert into public.pb_accesos (jugador, nombre, resultado, dispositivo, posicion)
    values (k, n, case when j.bloqueado then 'bloqueado' else 'entra' end, left(p_dispositivo, 60), p_posicion);
  if j.bloqueado then
    return jsonb_build_object('error', 'bloqueado');
  end if;

  delete from public.pb_sesiones where caduca < now();
  insert into public.pb_sesiones (jugador, caduca) values (k, now() + interval '2 hours') returning * into s;
  return jsonb_build_object('ok', true, 'token', s.token, 'caduca', s.caduca, 'nombre', j.nombre);
end $$;

-- Con un pase en vigor: entrega el playbook (y vuelve a mirar si lo han bloqueado).
create or replace function public.pb_contenido(p_token uuid)
returns jsonb
language plpgsql security definer set search_path = public
as $$
declare
  r record;
begin
  select s.caduca, j.nombre, j.bloqueado into r
    from public.pb_sesiones s join public.pb_jugadores j on j.clave = s.jugador
   where s.token = p_token and s.caduca > now();
  if not found then
    return jsonb_build_object('error', 'caducado');
  end if;
  if r.bloqueado then
    return jsonb_build_object('error', 'bloqueado');
  end if;
  return jsonb_build_object('ok', true, 'nombre', r.nombre, 'caduca', r.caduca,
    'html', (select html from public.pb_ajustes where id = 1));
end $$;

-- ---------- Panel del entrenador (solo admins) ----------
create or replace function public.pb_admin_datos()
returns jsonb
language plpgsql stable security definer set search_path = public
as $$
begin
  if not public.pb_es_admin() then raise exception 'no autorizado'; end if;
  return jsonb_build_object(
    'jugadores', coalesce((
      select jsonb_agg(x order by x.ultima desc nulls last, x.nombre)
      from (
        select j.clave, j.nombre, j.bloqueado,
               count(a.id) filter (where a.resultado = 'entra') as entradas,
               max(a.fecha) filter (where a.resultado = 'entra') as ultima,
               min(a.fecha) filter (where a.resultado = 'entra') as primera,
               count(a.id) filter (where a.resultado = 'bloqueado') as intentos,
               (select string_agg(distinct a2.posicion, ', ') from public.pb_accesos a2
                 where a2.jugador = j.clave and a2.posicion is not null) as posiciones
          from public.pb_jugadores j
          left join public.pb_accesos a on a.jugador = j.clave
         group by j.clave
      ) x), '[]'::jsonb),
    'accesos', coalesce((
      select jsonb_agg(y order by y.fecha desc)
      from (select nombre, fecha, resultado, dispositivo, posicion
              from public.pb_accesos order by fecha desc limit 300) y), '[]'::jsonb));
end $$;

create or replace function public.pb_admin_bloquear(p_clave text, p_bloqueado boolean)
returns void
language plpgsql security definer set search_path = public
as $$
begin
  if not public.pb_es_admin() then raise exception 'no autorizado'; end if;
  update public.pb_jugadores set bloqueado = p_bloqueado where clave = p_clave;
  if p_bloqueado then delete from public.pb_sesiones where jugador = p_clave; end if;
end $$;

-- Apuntar a alguien que aún no ha entrado (p. ej. para bloquearlo de antemano).
create or replace function public.pb_admin_anadir(p_nombre text, p_bloqueado boolean)
returns void
language plpgsql security definer set search_path = public
as $$
declare
  n text := regexp_replace(trim(coalesce(p_nombre, '')), '\s+', ' ', 'g');
begin
  if not public.pb_es_admin() then raise exception 'no autorizado'; end if;
  if length(n) < 2 or length(n) > 40 then raise exception 'nombre no válido'; end if;
  insert into public.pb_jugadores (clave, nombre, bloqueado) values (public.pb_norm(n), n, p_bloqueado)
    on conflict (clave) do update set bloqueado = excluded.bloqueado;
  if p_bloqueado then delete from public.pb_sesiones where jugador = public.pb_norm(n); end if;
end $$;

create or replace function public.pb_admin_cambiar_clave(p_clave text)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
begin
  if not public.pb_es_admin() then raise exception 'no autorizado'; end if;
  if length(coalesce(p_clave, '')) < 4 then raise exception 'el código necesita al menos 4 caracteres'; end if;
  update public.pb_ajustes set clave_hash = crypt(p_clave, gen_salt('bf')), actualizado = now() where id = 1;
end $$;

revoke all on function public.pb_norm(text), public.pb_es_admin(), public.pb_entrar(text, text, text, text),
  public.pb_contenido(uuid), public.pb_admin_datos(), public.pb_admin_bloquear(text, boolean),
  public.pb_admin_anadir(text, boolean), public.pb_admin_cambiar_clave(text) from public, anon, authenticated;
grant execute on function public.pb_entrar(text, text, text, text), public.pb_contenido(uuid) to anon, authenticated;
grant execute on function public.pb_admin_datos(), public.pb_admin_bloquear(text, boolean),
  public.pb_admin_anadir(text, boolean), public.pb_admin_cambiar_clave(text) to authenticated;
