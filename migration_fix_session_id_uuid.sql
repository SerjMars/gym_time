-- Migración correctiva: el id de gym_sessions es UUID, no bigint.
--
-- Las funciones delete_session y update_session_time de
-- migration_pin_personas.sql declararon el parámetro p_session_id como
-- bigint, pero la columna gym_sessions.id es de tipo uuid. Al pasar un
-- UUID (p.ej. 'cd5baef4-9a4f-449c-80af-a302393fa91c') a un parámetro
-- bigint, Postgres falla con:
--   invalid input syntax for type bigint: "cd5baef4-..."
-- Esto rompía eliminar y editar la hora de cualquier clase.
--
-- Esta migración elimina las versiones con firma bigint (para que no
-- queden dos sobrecargas ambiguas) y recrea ambas funciones con
-- p_session_id uuid, idénticas en lógica.
--
-- Ejecutar UNA sola vez en el SQL Editor de Supabase, después de
-- migration_pin_personas.sql.

-- ── Quitar las versiones incorrectas (parámetro bigint) ──
drop function if exists delete_session(bigint, text, text, text);
drop function if exists update_session_time(bigint, time, text, text, text);

-- ── Recrear con el tipo correcto (uuid) ──
create or replace function update_session_time(
  p_session_id uuid, p_time time,
  p_actor_name text default null, p_actor_pin text default null, p_admin_password text default null
)
returns void
language plpgsql security definer
set search_path = public
as $$
declare needs_pin boolean;
begin
  if p_admin_password is not null and check_admin_password(p_admin_password) then
    -- admin: autorizado
  else
    needs_pin := person_has_pin(coalesce(p_actor_name, ''));
    if needs_pin and not check_person_pin(p_actor_name, coalesce(p_actor_pin, '')) then
      raise exception 'PIN incorrecto.';
    end if;
  end if;
  update gym_sessions set time = p_time where id = p_session_id;
end;
$$;

create or replace function delete_session(
  p_session_id uuid,
  p_actor_name text default null, p_actor_pin text default null, p_admin_password text default null
)
returns void
language plpgsql security definer
set search_path = public
as $$
declare needs_pin boolean;
begin
  if p_admin_password is not null and check_admin_password(p_admin_password) then
    -- admin: autorizado
  else
    needs_pin := person_has_pin(coalesce(p_actor_name, ''));
    if needs_pin and not check_person_pin(p_actor_name, coalesce(p_actor_pin, '')) then
      raise exception 'PIN incorrecto.';
    end if;
  end if;
  delete from gym_sessions where id = p_session_id;
end;
$$;

-- ── Re-otorgar permisos con la nueva firma ──
grant execute on function update_session_time(uuid,time,text,text,text) to anon;
grant execute on function delete_session(uuid,text,text,text)           to anon;
