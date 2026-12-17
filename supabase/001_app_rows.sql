-- 공유 데이터 테이블 (모임·참석·입금·투표·자리 결과)
create table public.app_rows (
  id text primary key check (char_length(id) between 1 and 200),
  kind text not null check (kind in ('member','meeting','att','pay','poll','vote','seat','config')),
  data jsonb not null default '{}'::jsonb check (pg_column_size(data) < 20000),
  updated_at timestamptz not null default now()
);
create index app_rows_kind_idx on public.app_rows(kind);
alter table public.app_rows enable row level security;
create policy "anon read" on public.app_rows for select to anon, authenticated using (true);
create policy "anon insert" on public.app_rows for insert to anon, authenticated with check (true);
create policy "anon update" on public.app_rows for update to anon, authenticated using (true) with check (true);
create policy "anon delete" on public.app_rows for delete to anon, authenticated using (true);
create or replace function public.touch_updated_at() returns trigger language plpgsql set search_path = '' as $$
begin new.updated_at = now(); return new; end $$;
create trigger app_rows_touch before update on public.app_rows for each row execute function public.touch_updated_at();
alter publication supabase_realtime add table public.app_rows;
