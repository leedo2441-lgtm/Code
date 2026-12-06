import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-admin-key",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });

const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
const serviceKey =
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ??
  (Deno.env.get("SUPABASE_SECRET_KEYS")
    ? JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")!).default
    : "");
const adminKey = Deno.env.get("ADMIN_PANEL_KEY")!;

const admin = createClient(supabaseUrl, serviceKey, {
  auth: { autoRefreshToken: false, persistSession: false },
});

function requestIp(req: Request): string | null {
  // Prefer the proxy-provided client address. The deployment proxy must overwrite
  // these headers; do not trust arbitrary client-supplied forwarding headers.
  const raw =
    req.headers.get("cf-connecting-ip") ??
    req.headers.get("x-real-ip") ??
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    null;
  if (!raw) return null;
  const ip = raw.trim();
  if (ip.length > 64 || !/^[0-9a-fA-F:.]+$/.test(ip)) return null;
  return ip;
}

async function requireAdmin(req: Request): Promise<{ userId: string | null; error: string | null }> {
  const supplied = req.headers.get("x-admin-key") ?? "";
  const auth = req.headers.get("Authorization") ?? "";
  if (!adminKey) return { userId: null, error: "서버에 ADMIN_PANEL_KEY Secret이 설정되지 않았어." };
  if (!supplied) return { userId: null, error: "관리자 키가 서버에 전달되지 않았어." };
  if (supplied !== adminKey) return { userId: null, error: "사이트에 입력한 관리자 키와 서버 Secret이 일치하지 않아." };
  if (!auth.startsWith("Bearer ")) return { userId: null, error: "로그인 세션 토큰이 전달되지 않았어. 다시 로그인해 줘." };
  const token = auth.slice(7);
  const { data, error } = await admin.auth.getUser(token);
  if (error || !data.user) return { userId: null, error: "로그인 세션 검증에 실패했어. 로그아웃 후 다시 로그인해 줘." };
  return { userId: data.user.id, error: null };
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "POST only" }, 405);

  try {
    const body = await req.json().catch(() => ({}));
    const action = String(body.action ?? "");

    if (action === "check-access") {
      const auth = req.headers.get("Authorization") ?? "";
      if (auth.startsWith("Bearer ")) {
        const { data: sessionData } = await admin.auth.getUser(auth.slice(7));
        if (sessionData.user) {
          const { data: userData, error: userError } = await admin.auth.admin.getUserById(sessionData.user.id);
          if (userError) throw userError;
          const bannedUntil = userData.user?.banned_until;
          if (bannedUntil && new Date(bannedUntil).getTime() > Date.now()) {
            return json({ blocked: true, reason: "계정 이용이 정지됐어." });
          }
        }
      }
      const ip = requestIp(req);
      if (!ip) return json({ blocked: false, ipCheck: "unavailable" });
      const { data, error } = await admin
        .from("site_ip_bans")
        .select("reason")
        .eq("ip_address", ip)
        .maybeSingle();
      if (error) throw error;
      return json({ blocked: !!data, reason: data?.reason ?? null });
    }

    const adminCheck = await requireAdmin(req);
    const callerId = adminCheck.userId;
    if (!callerId) return json({ error: adminCheck.error ?? "관리자 인증이 필요해." }, 403);

    if (action === "stats" || action === "list-users") {
      const users: any[] = [];
      for (let page = 1; page <= 100; page++) {
        const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 1000 });
        if (error) throw error;
        users.push(...data.users);
        if (data.users.length < 1000) break;
      }
      const safeUsers = users.map((u) => ({
        id: u.id,
        username: u.user_metadata?.username ?? u.email?.split("@")[0] ?? "사용자",
        email: u.email ?? "",
        created_at: u.created_at,
        last_sign_in_at: u.last_sign_in_at,
        banned_until: u.banned_until ?? null,
      }));
      return json({ total: safeUsers.length, users: safeUsers });
    }

    if (action === "ban-user" || action === "unban-user") {
      const userId = String(body.userId ?? "");
      if (!userId) return json({ error: "계정 ID가 없어." }, 400);
      if (userId === callerId) return json({ error: "관리자 본인 계정은 여기서 밴할 수 없어." }, 400);
      const duration = action === "unban-user"
        ? "none"
        : body.permanent === true
          ? "876000h"
          : "24h";
      const { error } = await admin.auth.admin.updateUserById(userId, {
        ban_duration: duration,
      });
      if (error) throw error;
      return json({ ok: true });
    }

    if (action === "delete-user") {
      const userId = String(body.userId ?? "");
      if (!userId) return json({ error: "계정 ID가 없어." }, 400);
      if (userId === callerId) return json({ error: "관리자 본인 계정은 여기서 삭제할 수 없어." }, 400);
      const { error } = await admin.auth.admin.deleteUser(userId, false);
      if (error) throw error;
      return json({ ok: true });
    }

    if (action === "list-ip-bans") {
      const { data, error } = await admin
        .from("site_ip_bans")
        .select("ip_address,reason,created_at")
        .order("created_at", { ascending: false });
      if (error) throw error;
      return json({ bans: data ?? [] });
    }

    if (action === "ban-ip" || action === "unban-ip") {
      const ip = String(body.ip ?? "").trim();
      if (!/^[0-9a-fA-F:.]{3,64}$/.test(ip)) {
        return json({ error: "올바른 IPv4 또는 IPv6 주소를 입력해 줘." }, 400);
      }
      if (action === "ban-ip") {
        const { error } = await admin.from("site_ip_bans").upsert({
          ip_address: ip,
          reason: String(body.reason ?? "관리자 차단").slice(0, 200),
        }, { onConflict: "ip_address" });
        if (error) throw error;
      } else {
        const { error } = await admin.from("site_ip_bans").delete().eq("ip_address", ip);
        if (error) throw error;
      }
      return json({ ok: true });
    }

    return json({ error: "지원하지 않는 작업이야." }, 400);
  } catch (error) {
    console.error("admin-users error:", error);
    return json({ error: error instanceof Error ? error.message : "서버 오류" }, 500);
  }
});
