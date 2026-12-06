-- IP 차단 목록: Edge Function(service role)에서만 접근
create table if not exists public.site_ip_bans (
  ip_address text primary key,
  reason text not null default '관리자 차단',
  created_at timestamptz not null default now()
);

alter table public.site_ip_bans enable row level security;

-- anon/authenticated 역할에는 정책이나 권한을 주지 않는다.
revoke all on public.site_ip_bans from anon, authenticated;
grant all on public.site_ip_bans to service_role;
