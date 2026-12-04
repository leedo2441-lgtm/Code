const corsHeaders = {
  "Access-Control-Allow-Origin": "https://leedo2441-lgtm.github.io",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Vary": "Origin"
};
const enc = new TextEncoder();
function b64url(bytes) { let binary=""; for(const b of bytes) binary+=String.fromCharCode(b); return btoa(binary).replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_"); }
function fromB64url(s) { s=s.replace(/-/g,"+").replace(/_/g,"/"); return Uint8Array.from(atob(s+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0)); }
async function sign(data,secret) { const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]); return new Uint8Array(await crypto.subtle.sign("HMAC",key,enc.encode(data))); }
async function issueToken(secret) { const payload=b64url(enc.encode(JSON.stringify({role:"admin",exp:Date.now()+8*60*60*1000}))); return payload+"."+b64url(await sign(payload,secret)); }
async function validToken(token,secret) {
 try { const [payload,signature]=token.split("."); if(!payload||!signature)return false; const expected=await sign(payload,secret),actual=fromB64url(signature); if(actual.length!==expected.length||!actual.every((v,i)=>v===expected[i]))return false; const data=JSON.parse(new TextDecoder().decode(fromB64url(payload))); return data.role==="admin"&&data.exp>Date.now(); } catch { return false; }
}
function response(data,status=200) { return new Response(JSON.stringify(data),{status,headers:{...corsHeaders,"Content-Type":"application/json","Cache-Control":"no-store"}}); }
export default {
 async fetch(request,env) {
  if(request.method==="OPTIONS")return new Response(null,{headers:corsHeaders});
  const url=new URL(request.url);
  if(url.pathname==="/admin/verify"&&request.method==="POST") {
   if(!env.ADMIN_KEY||!env.SESSION_SECRET)return response({error:"서버 비밀값이 설정되지 않았어."},503);
   let body;try{body=await request.json()}catch{return response({error:"잘못된 요청이야."},400)}
   if(typeof body.key!=="string"||body.key.length>128)return response({error:"관리자 키가 올바르지 않아."},401);
   const [a,b]=await Promise.all([crypto.subtle.digest("SHA-256",enc.encode(body.key)),crypto.subtle.digest("SHA-256",enc.encode(env.ADMIN_KEY))]);
   const aa=new Uint8Array(a),bb=new Uint8Array(b);if(aa.length!==bb.length||!aa.every((v,i)=>v===bb[i]))return response({error:"관리자 키가 올바르지 않아."},401);
   return response({admin:true,token:await issueToken(env.SESSION_SECRET)});
  }
  if(url.pathname==="/admin/check"&&request.method==="GET") { const token=(request.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"");const ok=!!env.SESSION_SECRET&&await validToken(token,env.SESSION_SECRET);return response({admin:ok},ok?200:401); }
  return response({error:"Not found"},404);
 }
};
