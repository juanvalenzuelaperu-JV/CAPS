import { createClient } from "npm:@supabase/supabase-js@2";

const allowedOrigin = "https://juanvalenzuelaperu-jv.github.io";
const siteUrl = "https://juanvalenzuelaperu-jv.github.io/CAPS/investigadores.html";
const headers = {
  "Access-Control-Allow-Origin": allowedOrigin,
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin"
};
const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { ...headers, "Content-Type": "application/json", "Cache-Control": "no-store" }
});
const enc = (v: Uint8Array) => btoa(String.fromCharCode(...v)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");

async function hmac(secret: string, value: string) {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(value)));
}
function signingSecret() {
  const raw = Deno.env.get("SUPABASE_SECRET_KEYS");
  if (raw) return raw;
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!legacy) throw new Error("Missing signing key");
  return legacy;
}
async function validOwner(token: string) {
  const p = token.split(".");
  if (p.length !== 2) return false;
  try {
    const data = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(p[0].replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - p[0].length % 4) % 4)), c => c.charCodeAt(0))));
    if (data.scope !== "caps-owner" || typeof data.exp !== "number" || data.exp < Math.floor(Date.now() / 1000)) return false;
    const expected = await hmac(signingSecret(), p[0]);
    const given = Uint8Array.from(atob(p[1].replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - p[1].length % 4) % 4)), c => c.charCodeAt(0));
    if (given.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < given.length; i++) diff |= given[i] ^ expected[i];
    return diff === 0;
  } catch { return false; }
}
function admin() {
  const url = Deno.env.get("SUPABASE_URL");
  const raw = Deno.env.get("SUPABASE_SECRET_KEYS");
  const legacy = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  let key = legacy;
  if (raw) { try { key = JSON.parse(raw).default || key; } catch { key = raw || key; } }
  if (!url || !key) throw new Error("Missing server credentials");
  return createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false } });
}
function clean(value: unknown, max: number) { return String(value ?? "").trim().slice(0, max); }

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (req.method !== "POST") return reply({ error: "Método no permitido." }, 405);
  const origin = req.headers.get("origin");
  if (origin && origin !== allowedOrigin) return reply({ error: "Origen no autorizado." }, 403);

  try {
    const body = await req.json();
    const action = String(body.action || "");
    const db = admin();

    if (action === "submit_application") {
      const full_name = clean(body.full_name, 180);
      const birth_date = clean(body.birth_date, 10);
      const nationality = clean(body.nationality, 100);
      const national_id = clean(body.national_id, 40);
      const email = clean(body.email, 180).toLowerCase();
      const phone = clean(body.phone, 40);
      const other_languages = Array.isArray(body.other_languages) ? body.other_languages.slice(0, 20) : [];
      const certificates = Array.isArray(body.certificates) ? body.certificates.slice(0, 20) : [];

      if (full_name.length < 2 || !/^\d{4}-\d{2}-\d{2}$/.test(birth_date) || birth_date > new Date().toISOString().slice(0, 10) || nationality.length < 2 || national_id.length < 4 ||
          !/^\S+@\S+\.\S+$/.test(email) || phone.replace(/\D/g, "").length < 7) {
        return reply({ error: "Revisa los campos obligatorios de la solicitud." }, 400);
      }
      const { data: sameEmail, error: emailError } = await db.from("caps_researcher_applications").select("id").eq("email", email).maybeSingle();
      if (emailError) throw emailError;
      if (sameEmail) return reply({ error: "Ya existe una solicitud registrada con ese correo electrónico." }, 409);
      const { data: sameId, error: idError } = await db.from("caps_researcher_applications").select("id").eq("national_id", national_id).maybeSingle();
      if (idError) throw idError;
      if (sameId) return reply({ error: "Ya existe una solicitud con ese número de identificación." }, 409);

      const { data, error } = await db.from("caps_researcher_applications").insert({
        full_name, birth_date, nationality, national_id, email, phone, other_languages, certificates, status: "pending"
      }).select("id").single();
      if (error) throw error;
      return reply({ ok: true, id: data.id }, 201);
    }

    const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
    if (action === "complete_registration") {
      if (!token) return reply({ error: "Sesión de investigador no válida." }, 401);
      const { data: authData, error: authError } = await db.auth.getUser(token);
      if (authError || !authData.user) return reply({ error: "No se pudo validar la sesión del investigador." }, 401);
      const user = authData.user;
      if (!user.email_confirmed_at) return reply({ error: "Primero debes verificar tu correo electrónico." }, 403);
      const { data: account, error: accountError } = await db.from("caps_researcher_accounts").select("application_id").eq("auth_user_id", user.id).maybeSingle();
      if (accountError) throw accountError;
      if (!account) return reply({ error: "Esta cuenta no está vinculada a una solicitud aprobada por CAPS." }, 403);
      const { error: updateError } = await db.from("caps_researcher_applications").update({ status: "account_created", updated_at: new Date().toISOString() }).eq("id", account.application_id);
      if (updateError) throw updateError;
      return reply({ ok: true, completed: true });
    }

    if (!(await validOwner(token))) return reply({ error: "Se requiere la sesión maestra de CAPS." }, 401);

    if (action === "list_applications") {
      const { data, error } = await db.from("caps_researcher_applications")
        .select("id,full_name,birth_date,nationality,national_id,email,phone,education_level,mother_tongue,other_languages,certificates,status,created_at")
        .order("created_at", { ascending: false }).limit(500);
      if (error) throw error;
      return reply({ ok: true, applications: data || [] });
    }

    if (action === "approve_application") {
      const id = clean(body.application_id, 50);
      if (!/^[0-9a-f-]{36}$/i.test(id)) return reply({ error: "Solicitud no válida." }, 400);
      const { data: app, error: appError } = await db.from("caps_researcher_applications")
        .select("id,full_name,email,status").eq("id", id).maybeSingle();
      if (appError) throw appError;
      if (!app) return reply({ error: "No se encontró la solicitud." }, 404);
      if (app.status !== "pending") return reply({ error: "Solo se pueden aprobar solicitudes pendientes." }, 409);

      const { data: invited, error: inviteError } = await db.auth.admin.inviteUserByEmail(app.email, {
        data: { full_name: app.full_name, caps_researcher: true },
        redirectTo: siteUrl
      });
      if (inviteError) return reply({ error: "No se pudo enviar la invitación. Verifica la configuración de correo SMTP y que el correo no tenga ya una cuenta: " + inviteError.message }, 502);
      const authUserId = invited.user?.id;
      if (!authUserId) return reply({ error: "Supabase no devolvió el identificador de la cuenta invitada." }, 502);

      const { error: accountError } = await db.from("caps_researcher_accounts").insert({
        application_id: id, auth_user_id: authUserId, email: app.email
      });
      if (accountError) throw accountError;
      const { data: researcherCode, error: codeError } = await db.rpc("assign_caps_researcher_code", {
        p_application_id: id
      });
      if (codeError || !researcherCode) throw codeError || new Error("No se pudo asignar el código del investigador.");
      const { error: updateError } = await db.from("caps_researcher_applications")
        .update({ status: "invited", updated_at: new Date().toISOString() }).eq("id", id);
      if (updateError) throw updateError;
      return reply({ ok: true, invited: true });
    }


    if (action === "correct_application_email" || action === "resend_activation") {
      const id = clean(body.application_id, 50);
      if (!/^[0-9a-f-]{36}$/i.test(id)) return reply({ error: "Solicitud no válida." }, 400);
      const { data: app, error: appError } = await db.from("caps_researcher_applications")
        .select("id,full_name,email,status").eq("id", id).maybeSingle();
      if (appError) throw appError;
      if (!app) return reply({ error: "No se encontró la solicitud." }, 404);
      if (app.status !== "invited") return reply({ error: "Esta operación solo está disponible para invitaciones pendientes." }, 409);
      const { data: account, error: accountError } = await db.from("caps_researcher_accounts")
        .select("auth_user_id,email").eq("application_id", id).maybeSingle();
      if (accountError) throw accountError;
      if (!account?.auth_user_id) return reply({ error: "No existe una cuenta de autenticación vinculada." }, 409);
      const { data: authResult, error: authLookupError } = await db.auth.admin.getUserById(account.auth_user_id);
      if (authLookupError || !authResult?.user) return reply({ error: "No se pudo verificar la cuenta vinculada." }, 409);
      const authUser = authResult.user;
      if (authUser.email_confirmed_at || authUser.last_sign_in_at || authUser.confirmed_at) {
        return reply({ error: "La cuenta ya verificó su correo o inició sesión. Se requiere una revisión distinta." }, 409);
      }
      if ((authUser.email || "").toLowerCase() !== app.email.toLowerCase() ||
          (account.email || "").toLowerCase() !== app.email.toLowerCase()) {
        return reply({ error: "Los correos de solicitud, cuenta vinculada y Auth no coinciden. No se realizaron cambios." }, 409);
      }

      if (action === "correct_application_email") {
        const newEmail = clean(body.new_email, 180).toLowerCase();
        if (!/^\S+@\S+\.\S+$/.test(newEmail)) return reply({ error: "Escribe un correo válido." }, 400);
        if (newEmail === app.email.toLowerCase()) return reply({ error: "El nuevo correo coincide con el actual." }, 400);
        const { data: duplicate, error: duplicateError } = await db.from("caps_researcher_applications")
          .select("id").eq("email", newEmail).neq("id", id).maybeSingle();
        if (duplicateError) throw duplicateError;
        if (duplicate) return reply({ error: "Ese correo ya pertenece a otra solicitud CAPS." }, 409);

        const { error: authUpdateError } = await db.auth.admin.updateUserById(authUser.id, {
          email: newEmail,
          email_confirm: true
        });
        if (authUpdateError) return reply({ error: "Supabase no pudo actualizar el correo: " + authUpdateError.message }, 409);

        let appUpdated = false;
        let accountUpdated = false;
        let auditId: number | null = null;
        try {
          const { data: appRow, error: appUpdateError } = await db.from("caps_researcher_applications")
            .update({ email: newEmail, updated_at: new Date().toISOString() })
            .eq("id", id).eq("email", app.email).select("id").maybeSingle();
          if (appUpdateError || !appRow) throw appUpdateError || new Error("La solicitud cambió durante la operación.");
          appUpdated = true;

          const { data: accountRow, error: accountUpdateError } = await db.from("caps_researcher_accounts")
            .update({ email: newEmail }).eq("application_id", id).eq("auth_user_id", authUser.id)
            .select("application_id").maybeSingle();
          if (accountUpdateError || !accountRow) throw accountUpdateError || new Error("No se pudo actualizar el vínculo.");
          accountUpdated = true;

          const { data: auditRow, error: auditError } = await db.from("caps_researcher_email_audit")
            .insert({ application_id: id, previous_email: app.email, new_email: newEmail })
            .select("id").single();
          if (auditError) throw auditError;
          auditId = auditRow.id;
        } catch (dbError) {
          if (appUpdated) await db.from("caps_researcher_applications").update({ email: app.email }).eq("id", id);
          if (accountUpdated) await db.from("caps_researcher_accounts").update({ email: app.email }).eq("application_id", id);
          if (auditId !== null) await db.from("caps_researcher_email_audit").delete().eq("id", auditId);
          await db.auth.admin.updateUserById(authUser.id, { email: app.email, email_confirm: false });
          throw dbError;
        }

        const { error: mailError } = await db.auth.resetPasswordForEmail(newEmail, { redirectTo: siteUrl });
        if (mailError) return reply({ ok: true, email_updated: true, email_sent: false,
          warning: "El correo quedó corregido, pero no se pudo enviar el enlace. Usa REENVIAR ACTIVACIÓN." });
        return reply({ ok: true, email_updated: true, email_sent: true });
      }

      const { error: resendError } = await db.auth.resetPasswordForEmail(app.email, { redirectTo: siteUrl });
      if (resendError) return reply({ error: "No se pudo enviar el enlace de activación: " + resendError.message }, 502);
      return reply({ ok: true, email_sent: true });
    }

    if (action === "reject_application") {
      const id = clean(body.application_id, 50);
      if (!/^[0-9a-f-]{36}$/i.test(id)) return reply({ error: "Solicitud no válida." }, 400);
      const { data, error } = await db.from("caps_researcher_applications")
        .update({ status: "rejected", updated_at: new Date().toISOString() })
        .eq("id", id).eq("status", "pending").select("id").maybeSingle();
      if (error) throw error;
      if (!data) return reply({ error: "La solicitud ya no está pendiente o no existe." }, 409);
      return reply({ ok: true, rejected: true });
    }

    return reply({ error: "Acción desconocida." }, 400);
  } catch (error) {
    console.error(error);
    return reply({ error: "No se pudo completar la operación. Inténtalo nuevamente." }, 500);
  }
});