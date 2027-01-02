import { createClient } from "npm:@supabase/supabase-js@2";

const allowedOrigins = new Set([
  "https://express27-bing.github.io",
  "https://splendorous-pasca-9b52f6.netlify.app",
  "https://exquisite-haupia-b9080a.netlify.app",
  "https://precious-macaron-574298.netlify.app",
  "https://sparkling-sundae-55f828.netlify.app",
]);

function headers(req: Request) {
  const origin = req.headers.get("Origin") ?? "";
  const h: Record<string,string> = {
    "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Content-Type": "application/json",
    "Vary": "Origin",
  };
  if (allowedOrigins.has(origin)) h["Access-Control-Allow-Origin"] = origin;
  return h;
}
function reply(req: Request, body: Record<string,unknown>, status=200) {
  return new Response(JSON.stringify(body),{status,headers:headers(req)});
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok",{headers:headers(req)});
  if (req.method !== "POST") return reply(req,{ok:false,message:"Method not allowed."},405);

  const authorization = req.headers.get("Authorization") ?? "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) return reply(req,{ok:false,message:"A signed-in Super Admin session is required."},401);

  const url = Deno.env.get("SUPABASE_URL");
  const publicKey = Deno.env.get("SUPABASE_ANON_KEY") ?? Deno.env.get("SUPABASE_PUBLISHABLE_KEY");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? Deno.env.get("SUPABASE_SECRET_KEY");
  if (!url || !publicKey || !serviceKey) return reply(req,{ok:false,message:"Administration service is not configured."},500);

  const auth = createClient(url,publicKey,{auth:{persistSession:false,autoRefreshToken:false}});
  const {data:authData,error:authError} = await auth.auth.getUser(match[1]);
  const user = authData.user;
  if (authError || !user) return reply(req,{ok:false,message:"Your session is invalid or expired. Sign in again."},401);
  if (user.app_metadata?.role !== "super_admin") return reply(req,{ok:false,message:"Super Admin access is required."},403);

  let body: Record<string,unknown>;
  try { body = await req.json(); } catch { return reply(req,{ok:false,message:"Invalid request body."},400); }
  const admin = createClient(url,serviceKey,{auth:{persistSession:false,autoRefreshToken:false}});
  const action = body.action;

  if (action === "list_requests") {
    const {data,error} = await admin.from("shop_registration_requests")
      .select("id,business_name,owner_full_name,phone,physical_address,business_type,email,status,created_at,reviewed_at,rejection_reason")
      .eq("status","pending").order("created_at",{ascending:true}).limit(200);
    if (error) {
      console.error("Registration request list failed:",error.message);
      return reply(req,{ok:false,message:"Could not load shop registration requests."},500);
    }
    return reply(req,{ok:true,requests:data ?? []});
  }

  if (action === "review_request") {
    const requestId = typeof body.request_id === "string" ? body.request_id : "";
    const decision = typeof body.decision === "string" ? body.decision : "";
    const reason = typeof body.reason === "string" ? body.reason.trim() : "";
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    if (!uuid.test(requestId) || !["approve","reject"].includes(decision)) {
      return reply(req,{ok:false,message:"Choose a valid application and review decision."},400);
    }
    if (decision === "reject" && (reason.length < 3 || reason.length > 500)) {
      return reply(req,{ok:false,message:"Enter a rejection reason between 3 and 500 characters."},400);
    }
    const {data,error} = await admin.rpc("admin_review_shop_registration",{
      p_request_id:requestId,
      p_admin_user_id:user.id,
      p_decision:decision,
      p_reason:reason || null,
    });
    if (error) {
      console.error("Registration review failed:",error.message);
      const status = error.code === "42501" ? 403 : error.code === "P0002" ? 404 : 409;
      return reply(req,{ok:false,message:error.message || "The application could not be reviewed."},status);
    }
    return reply(req,{ok:true,result:data,message:decision === "approve" ? "Shop approved. The owner account, initial branch and till are ready, and the 7-day trial has been granted." : "Shop application rejected."});
  }

  return reply(req,{ok:false,message:"Unknown registration administration action."},400);
});