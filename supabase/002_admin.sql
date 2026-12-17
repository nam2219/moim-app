-- 회원 명단은 관리자 비밀번호로만 수정 (서버에서 검사)
create extension if not exists pgcrypto with schema extensions;
create table if not exists public.admin_secret (id int primary key default 1 check (id = 1), pin_hash text not null, fails int not null default 0, locked_until timestamptz);
alter table public.admin_secret enable row level security;
revoke all on public.admin_secret from anon, authenticated;

-- 기존 정책은 그대로 두고, 'member' 행 쓰기를 막는 제한 정책을 추가 (AND 조건)
create policy "no direct member insert" on public.app_rows as restrictive for insert to anon, authenticated with check (kind <> 'member');
create policy "no direct member update" on public.app_rows as restrictive for update to anon, authenticated using (kind <> 'member') with check (kind <> 'member');
create policy "no direct member delete" on public.app_rows as restrictive for delete to anon, authenticated using (kind <> 'member');

create or replace function public.admin_has_pin() returns boolean language sql security definer set search_path = '' as $$
  select exists(select 1 from public.admin_secret) $$;

-- 틀린 횟수가 저장되도록 예외 대신 true/false 반환
create or replace function public._admin_ok(p text) returns boolean language plpgsql security definer set search_path = '' as $$
declare s public.admin_secret;
begin
  select * into s from public.admin_secret where id = 1 for update;
  if s is null then return false; end if;
  if s.locked_until is not null and s.locked_until > now() then raise exception '비밀번호를 5번 틀려 10분간 잠겼습니다'; end if;
  if s.pin_hash <> extensions.crypt(coalesce(p,''), s.pin_hash) then
    update public.admin_secret set fails = fails + 1, locked_until = case when fails + 1 >= 5 then now() + interval '10 minutes' else null end where id = 1;
    return false;
  end if;
  update public.admin_secret set fails = 0, locked_until = null where id = 1;
  return true;
end $$;

create or replace function public.admin_verify(pin text) returns boolean language sql security definer set search_path = '' as $$
  select public._admin_ok(pin) $$;

create or replace function public.admin_set_pin(new_pin text, old_pin text default null) returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if char_length(coalesce(new_pin,'')) < 6 then raise exception '비밀번호는 6자 이상이어야 합니다'; end if;
  if exists(select 1 from public.admin_secret) then
    if not public._admin_ok(old_pin) then return false; end if;
    update public.admin_secret set pin_hash = extensions.crypt(new_pin, extensions.gen_salt('bf')) where id = 1;
  else
    insert into public.admin_secret(id, pin_hash) values (1, extensions.crypt(new_pin, extensions.gen_salt('bf')));
  end if;
  return true;
end $$;

create or replace function public.admin_member(pin text, member_name text, do_add boolean) returns boolean language plpgsql security definer set search_path = '' as $$
declare n text := btrim(coalesce(member_name,''));
begin
  if not public._admin_ok(pin) then return false; end if;
  if char_length(n) < 1 or char_length(n) > 20 then raise exception '이름은 1~20자로 입력해 주세요'; end if;
  if do_add then
    insert into public.app_rows(id, kind, data) values ('member:' || n, 'member', jsonb_build_object('name', n)) on conflict (id) do nothing;
  else
    delete from public.app_rows where id = 'member:' || n;
  end if;
  return true;
end $$;

revoke all on function public._admin_ok(text) from public, anon, authenticated;
revoke all on function public.admin_has_pin() from public;
revoke all on function public.admin_verify(text) from public;
revoke all on function public.admin_set_pin(text, text) from public;
revoke all on function public.admin_member(text, text, boolean) from public;
grant execute on function public.admin_has_pin() to anon, authenticated;
grant execute on function public.admin_verify(text) to anon, authenticated;
grant execute on function public.admin_set_pin(text, text) to anon, authenticated;
grant execute on function public.admin_member(text, text, boolean) to anon, authenticated;
