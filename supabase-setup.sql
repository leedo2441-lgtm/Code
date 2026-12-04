-- 미적분 탐구실: Supabase 공유 공지/퀴즈 설정
-- Supabase Dashboard > SQL Editor > New query 에서 전체 실행

create table if not exists public.site_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.site_announcements (
  id bigint generated always as identity primary key,
  title text not null,
  content text not null default '',
  author_id uuid references auth.users(id),
  author text not null default '관리자',
  created_at timestamptz not null default now()
);

create table if not exists public.site_quizzes (
  id bigint generated always as identity primary key,
  quiz_date date not null,
  question text not null,
  answer text not null,
  explanation text not null default '',
  author_id uuid references auth.users(id),
  author text not null default '관리자',
  created_at timestamptz not null default now()
);

alter table public.site_admins enable row level security;
alter table public.site_announcements enable row level security;
alter table public.site_quizzes enable row level security;

-- 관리자 여부는 서버 측에서 auth.uid()로 판정한다.
create or replace function public.is_site_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.site_admins
    where user_id = (select auth.uid())
  );
$$;

revoke all on function public.is_site_admin() from public;
grant execute on function public.is_site_admin() to authenticated;

-- 작성자와 작성자 ID는 브라우저 입력을 신뢰하지 않고 인증 정보로 설정한다.
create or replace function public.set_site_content_author()
returns trigger
language plpgsql
security invoker
set search_path = public
as $$
begin
  new.author_id := auth.uid();
  new.author := coalesce(auth.jwt() ->> 'email', '관리자');
  return new;
end;
$$;

drop trigger if exists site_announcements_set_author on public.site_announcements;
create trigger site_announcements_set_author
before insert on public.site_announcements
for each row execute function public.set_site_content_author();

drop trigger if exists site_quizzes_set_author on public.site_quizzes;
create trigger site_quizzes_set_author
before insert on public.site_quizzes
for each row execute function public.set_site_content_author();

-- 모든 방문자는 공지/퀴즈를 읽을 수 있다.
drop policy if exists "Public can read announcements" on public.site_announcements;
create policy "Public can read announcements"
on public.site_announcements for select
to anon, authenticated
using (true);

drop policy if exists "Public can read quizzes" on public.site_quizzes;
create policy "Public can read quizzes"
on public.site_quizzes for select
to anon, authenticated
using (true);

-- 등록은 site_admins에 등록된 Supabase 계정만 가능하다.
drop policy if exists "Site admins can publish announcements" on public.site_announcements;
create policy "Site admins can publish announcements"
on public.site_announcements for insert
to authenticated
with check (public.is_site_admin());

drop policy if exists "Site admins can publish quizzes" on public.site_quizzes;
create policy "Site admins can publish quizzes"
on public.site_quizzes for insert
to authenticated
with check (public.is_site_admin());

grant select on public.site_announcements, public.site_quizzes to anon, authenticated;
grant insert on public.site_announcements, public.site_quizzes to authenticated;

-- 관리자 등록은 아래 과정을 마친 뒤 별도로 실행:
-- 1) 사이트 관리자 센터에서 Supabase 계정을 만들고 이메일 인증을 완료한다.
-- 2) 아래 YOUR_EMAIL을 그 계정 이메일로 바꾸고 SQL Editor에서 실행한다.
-- insert into public.site_admins (user_id)
-- select id from auth.users where email = 'YOUR_EMAIL'
-- on conflict (user_id) do nothing;
