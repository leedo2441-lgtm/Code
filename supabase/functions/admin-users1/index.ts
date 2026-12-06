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

async function authenticate(req: Request): Promise<{ user: any | null; error: string | null }> {
  const auth = req.headers.get("Authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return { user: null, error: "로그인이 필요해. 로그아웃 후 다시 로그인해 줘." };
  const { data, error } = await admin.auth.getUser(auth.slice(7));
  if (error || !data.user) return { user: null, error: "로그인 세션 검증에 실패했어. 다시 로그인해 줘." };
  return { user: data.user, error: null };
}

async function isAdminUser(user: any): Promise<boolean> {
  const username = String(user.user_metadata?.username ?? "").toLowerCase();
  const email = String(user.email ?? "").toLowerCase();
  if (username === "01000lllww" && email === "01000lllww@accounts.example.com") return true;
  const { data, error } = await admin.from("site_admins").select("user_id").eq("user_id", user.id).maybeSingle();
  if (error) throw error;
  return !!data;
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

    const authCheck = await authenticate(req);
    const caller = authCheck.user;
    if (!caller) return json({ error: authCheck.error ?? "로그인이 필요해." }, 401);
    const callerId = caller.id;
    if (!(await isAdminUser(caller))) return json({ error: "관리자 권한이 없어. 메인관리자에게 권한을 요청해 줘." }, 403);

    if (action === "list-admins" || action === "grant-admin" || action === "revoke-admin") {
      const isMaster = String(caller.user_metadata?.username ?? "").toLowerCase() === "01000lllww"
        && String(caller.email ?? "").toLowerCase() === "01000lllww@accounts.example.com";
      if (!isMaster) return json({ error: "관리자 지정 및 해제는 메인관리자만 할 수 있어." }, 403);
      if (action === "list-admins") {
        const { data, error } = await admin.from("site_admins").select("user_id,username,created_at").order("created_at", { ascending: true });
        if (error) throw error;
        return json({ admins: [{ user_id: callerId, username: "01000lllww", master: true }, ...(data ?? [])] });
      }
      const targetId = String(body.userId ?? "");
      if (!targetId || targetId === callerId) return json({ error: "대상 계정을 확인해 줘." }, 400);
      if (action === "grant-admin") {
        const { data: target, error: targetError } = await admin.auth.admin.getUserById(targetId);
        if (targetError || !target.user) return json({ error: "대상 계정을 찾을 수 없어." }, 404);
        const { error } = await admin.from("site_admins").upsert({
          user_id: targetId,
          username: String(target.user.user_metadata?.username ?? target.user.email ?? "사용자")
        }, { onConflict: "user_id" });
        if (error) throw error;
      } else {
        const { error } = await admin.from("site_admins").delete().eq("user_id", targetId);
        if (error) throw error;
      }
      return json({ ok: true });
    }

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
