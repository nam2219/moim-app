-- 관리자 기능 제거: 회원 명단도 누구나 수정
drop policy if exists "no direct member insert" on public.app_rows;
drop policy if exists "no direct member update" on public.app_rows;
drop policy if exists "no direct member delete" on public.app_rows;
drop function if exists public.admin_member(text, text, boolean);
drop function if exists public.admin_set_pin(text, text);
drop function if exists public.admin_verify(text);
drop function if exists public.admin_has_pin();
drop function if exists public._admin_ok(text);
drop table if exists public.admin_secret;
