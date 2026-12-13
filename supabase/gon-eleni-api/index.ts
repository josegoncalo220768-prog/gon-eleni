// Gon$Eleni — login por usuário, aprovação pelo administrador e dados separados por usuário.
// Toda a regra fica na função do banco public.gon_api (schema "gon"); aqui só chamamos o
// banco com a chave de serviço e enviamos os e-mails pelo Gmail (porta 465).
// Secrets: GMAIL_APP_PASSWORD (senha de app do Google). Opcionais: GMAIL_USER, ALLOWED_ORIGINS.

const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SERVICE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
const GMAIL_USER = Deno.env.get("GMAIL_USER") ?? "josegoncalo220768@gmail.com";
const ALLOWED_ORIGINS = (Deno.env.get("ALLOWED_ORIGINS") ?? "https://gon-eleni.onrender.com,https://gefinanceira.com.br,https://www.gefinanceira.com.br")
  .split(",").map((s) => s.trim()).filter(Boolean);
const ACTIONS = new Set([
  "send_code", "verify_code", "login", "me", "logout", "set_password",
  "data_get", "data_put", "admin_list", "admin_set", "admin_delete", "admin_invite", "admin_extend",
]);
const MAX_BYTES = 6_000_000;

function cors(origin: string | null): Record<string, string> {
  const allowed = origin && ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0];
  return {
    "Access-Control-Allow-Origin": allowed,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "content-type, authorization, apikey, x-client-info",
    "Vary": "Origin",
  };
}

function json(status: number, body: unknown, origin: string | null) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...cors(origin), "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

type Mail = { to: string; subject: string; text: string };

let transporter: any = null;
async function sendMail(m: Mail) {
  const testHook = (globalThis as any).__testSendMail;
  if (testHook) return testHook(m);
  const pass = Deno.env.get("GMAIL_APP_PASSWORD");
  if (!pass) throw new Error("GMAIL_APP_PASSWORD não configurado");
  if (!transporter) {
    const nodemailer = (await import("npm:nodemailer@6.9.16")).default;
    transporter = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 465,
      secure: true,
      auth: { user: GMAIL_USER, pass: pass.replace(/\s+/g, "") },
    });
  }
  await transporter.sendMail({
    from: `"Gon$Eleni" <${GMAIL_USER}>`,
    to: m.to,
    subject: m.subject,
    text: m.text,
  });
}

async function callDb(action: string, body: unknown, token: string | null) {
  const r = await fetch(`${SUPABASE_URL}/rest/v1/rpc/gon_api`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "apikey": SERVICE_KEY,
      "Authorization": `Bearer ${SERVICE_KEY}`,
    },
    body: JSON.stringify({ p_action: action, p_body: body ?? {}, p_token: token }),
  });
  if (!r.ok) throw new Error(`db ${r.status}: ${(await r.text()).slice(0, 200)}`);
  return await r.json();
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("Origin");
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(origin) });
  if (origin && !ALLOWED_ORIGINS.includes(origin)) return json(403, { ok: false, error: "origin" }, origin);
  if (req.method !== "POST") return json(405, { ok: false, error: "method" }, origin);

  const raw = await req.text();
  if (raw.length > MAX_BYTES) return json(413, { ok: false, error: "too_large" }, origin);
  let body: any;
  try { body = JSON.parse(raw); } catch { return json(400, { ok: false, error: "json" }, origin); }
  const action = String(body?.action ?? "");
  if (!ACTIONS.has(action)) return json(400, { ok: false, error: "bad_action" }, origin);
  const token = /^[0-9a-f]{64}$/.test(String(body?.token ?? "")) ? String(body.token) : null;

  let result: any;
  try {
    result = await callDb(action, body?.data ?? {}, token);
  } catch (e) {
    console.error("db_error", action, String(e));
    return json(502, { ok: false, error: "server" }, origin);
  }
  if (!result || typeof result !== "object") return json(502, { ok: false, error: "server" }, origin);

  const mails: Mail[] = Array.isArray(result.mail) ? result.mail : [];
  const status = Number(result.status) || (result.ok ? 200 : 400);
  delete result.mail;
  delete result.status;

  if (mails.length) {
    try {
      for (const m of mails) await sendMail(m);
    } catch (e) {
      console.error("mail_error", action, String(e));
      if (action === "send_code") {
        return json(502, { ok: false, error: "mail_failed" }, origin);
      }
      result.mailFailed = true;
    }
  }
  return json(status, result, origin);
});
