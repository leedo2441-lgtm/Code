# 관리자 계정 관리 기능 설정

이 저장소의 GitHub Pages 파일은 화면만 제공한다. 계정 목록·밴·삭제는 Supabase Edge Function에서 실행한다.

## 1. 데이터베이스 설정
Supabase Dashboard → SQL Editor에서 아래 마이그레이션 내용을 실행한다.

- `supabase/migrations/202612060001_admin_ip_bans.sql`

## 2. Edge Function 배포
Supabase Dashboard → Edge Functions에서 `admin-users` 함수를 만든 뒤 다음 파일 내용을 배포한다.

- `supabase/functions/admin-users/index.ts`

배포 설정에서 **Verify JWT를 끈다**. 함수 안에서 관리자 요청의 사용자 JWT를 직접 검증하며, 비로그인 방문자의 IP 차단 확인 요청도 받기 때문이다.

## 3. 비밀 환경변수
Supabase Dashboard → Edge Functions → Secrets에 다음 항목을 추가한다.

- `ADMIN_PANEL_KEY`: 직접 만든 새롭고 긴 관리자 비밀키. 기존 웹페이지에 노출됐던 예전 키는 사용하지 않는다.

Supabase가 제공하는 `SUPABASE_URL` 및 서버용 secret/service-role key 환경변수는 Edge Function에 자동 제공된다. 서버용 키를 HTML이나 브라우저 코드에 넣지 않는다.

## 4. 확인
배포가 끝나면 사이트에 로그인하고 관리자 원판 → 관리자 키 입력에서 3단계의 `ADMIN_PANEL_KEY`를 입력한다.

관리자 센터에서 계정 수, 계정 목록, 24시간 밴, 영구 밴, 밴 해제, 계정 삭제, IP 밴 및 해제를 확인할 수 있다.

## 제한 사항
GitHub Pages는 정적 호스팅이므로 Edge Function의 IP 확인은 사이트 진입 시 차단 화면을 보여주는 방식이다. Supabase API를 직접 호출하는 우회까지 막는 네트워크 방화벽은 아니다. 완전한 IP 차단은 Cloudflare 같은 프록시를 도메인 앞에 두고 해당 프록시에서 차단해야 한다. 현재 GitHub Pages 기본 주소만으로는 네트워크 수준 IP 차단을 보장할 수 없다.

계정 삭제는 Supabase Auth 계정을 실제 삭제한다. 관련 테이블이 `auth.users`에 외래 키로 연결돼 있으면 cascade 설정에 따라 연결 데이터도 삭제될 수 있다.
