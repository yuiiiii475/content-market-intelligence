-- PHASE 5A: password-account lifecycle metadata.
-- Supabase Auth remains the password verifier; no plaintext passwords are stored here.

begin;
alter table public.platform_users
  add column if not exists must_change_password boolean not null default true,
  add column if not exists password_changed_at timestamptz,
  add column if not exists last_login_at timestamptz;

create or replace function public.set_platform_password_changed()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  update public.platform_users
     set must_change_password = false,
         password_changed_at = now(),
         updated_at = now()
   where auth_user_id = new.id;
  return new;
end;
$$;

drop trigger if exists on_auth_password_changed_platform on auth.users;
create trigger on_auth_password_changed_platform
after update of encrypted_password on auth.users
for each row
when (old.encrypted_password is distinct from new.encrypted_password)
execute function public.set_platform_password_changed();

commit;
