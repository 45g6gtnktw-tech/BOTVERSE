
const OWNER_DISCORD_ID = "918524871141638206";
const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(v => v.trim())
    .find(v => v.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

function redirect(url, cookies = []) {
  const headers = new Headers({
    Location: url,
    "Cache-Control": "no-store"
  });

  for (const cookie of (Array.isArray(cookies) ? cookies : [cookies])) {
    headers.append("Set-Cookie", cookie);
  }

  return new Response(null, { status: 302, headers });
}

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

function clearCookie(name) {
  return `${name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}

async function getSession(request, env) {
  const id = getCookie(request, "silver_hat_session");
  if (!id || !env.DB) return null;

  return env.DB.prepare(
    "SELECT session_id, discord_id, username FROM sessions WHERE session_id = ? AND expires_at > ?"
  ).bind(id, Date.now()).first();
}

async function requireOwner(request, env) {
  const session = await getSession(request, env);

  if (!session || session.discord_id !== OWNER_DISCORD_ID) {
    return null;
  }

  return session;
}

async function fetchHostingBots(env) {
  const keys = [
    env.BOT_HOSTING_API_KEY,
    env.BOT_HOSTING_API_KEY_2
  ].filter(Boolean);

  if (!keys.length) throw new Error("Hosting keys missing");

  const results = await Promise.all(keys.map(async (key, index) => {
    const response = await fetch(
      "https://bot-hosting.net/api/v1/deployments",
      {
        headers: {
          Authorization: `Bearer ${key}`
        }
      }
    );

    if (!response.ok) throw new Error("Hosting API error");

    const data = await response.json();
    const deployments = Array.isArray(data)
      ? data
      : data.deployments || [];

    return deployments.map(bot => ({
      id: String(bot.id),
      state: bot.state || "unknown",
      runtime: bot.runtime || null,
      account: index + 1
    }));
  }));

  return results.flat();
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // فحص عمل النظام
    if (url.pathname === "/api/health") {
      return json({
        success: true,
        message: "Silver Hat API is working"
      });
    }

    // بدء تسجيل الدخول عبر Discord
    if (url.pathname === "/auth/discord" && request.method === "GET") {
      if (
        !env.DISCORD_CLIENT_ID ||
        !env.DISCORD_CLIENT_SECRET ||
        !env.DISCORD_REDIRECT_URI ||
        !env.DB
      ) {
        return json({
          success: false,
          error: "OAuth configuration missing"
        }, 500);
      }

      const state = crypto.randomUUID();

      await env.DB.prepare(
        "INSERT INTO oauth_states (state, created_at) VALUES (?, ?)"
      ).bind(state, Date.now()).run();

      const discordUrl = new URL(
        "https://discord.com/oauth2/authorize"
      );

      discordUrl.searchParams.set("client_id", env.DISCORD_CLIENT_ID);
      discordUrl.searchParams.set("redirect_uri", env.DISCORD_REDIRECT_URI);
      discordUrl.searchParams.set("response_type", "code");
      discordUrl.searchParams.set("scope", "identify");
      discordUrl.searchParams.set("state", state);

      return redirect(discordUrl.toString(), [
        `oauth_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`
      ]);
    }

    // استقبال Discord callback
    if (
      url.pathname === "/auth/discord/callback" &&
      request.method === "GET"
    ) {
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      const savedState = getCookie(request, "oauth_state");

      if (
        !code ||
        !state ||
        !savedState ||
        state !== savedState ||
        !env.DB
      ) {
        return new Response("Invalid login request", { status: 400 });
      }

      const stateRow = await env.DB.prepare(
        "SELECT state, created_at FROM oauth_states WHERE state = ?"
      ).bind(state).first();

      await env.DB.prepare(
        "DELETE FROM oauth_states WHERE state = ?"
      ).bind(state).run();

      if (
        !stateRow ||
        Date.now() - stateRow.created_at > 600000 ||
        Date.now() < stateRow.created_at
      ) {
        return new Response("Login session expired", { status: 400 });
      }

      try {
        const tokenResponse = await fetch(
          "https://discord.com/api/oauth2/token",
          {
            method: "POST",
            headers: {
              "Content-Type": "application/x-www-form-urlencoded"
            },
            body: new URLSearchParams({
              client_id: env.DISCORD_CLIENT_ID,
              client_secret: env.DISCORD_CLIENT_SECRET,
              grant_type: "authorization_code",
              code,
              redirect_uri: env.DISCORD_REDIRECT_URI
            })
          }
        );

        if (!tokenResponse.ok) {
          return new Response("Discord login failed", { status: 502 });
        }

        const tokenData = await tokenResponse.json();

        const userResponse = await fetch(
          "https://discord.com/api/users/@me",
          {
            headers: {
              Authorization: `Bearer ${tokenData.access_token}`
            }
          }
        );

        if (!userResponse.ok) {
          return new Response("Could not verify Discord account", {
            status: 502
          });
        }

        const user = await userResponse.json();
        const sessionId = crypto.randomUUID();
        const now = Date.now();

        await env.DB.prepare(
          `INSERT INTO sessions
          (session_id, discord_id, username, created_at, expires_at)
          VALUES (?, ?, ?, ?, ?)`
        ).bind(
          sessionId,
          user.id,
          user.username,
          now,
          now + SESSION_DURATION
        ).run();

        return redirect("/dashboard.html", [
          `silver_hat_session=${sessionId}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`,
          clearCookie("oauth_state")
        ]);
      } catch {
        return new Response("Login could not be completed", {
          status: 500
        });
      }
    }

    // معلومات الحساب الحالي
    if (url.pathname === "/api/me" && request.method === "GET") {
      const session = await getSession(request, env);

      if (!session) {
        return json({
          success: false,
          logged_in: false
        }, 401);
      }

      return json({
        success: true,
        logged_in: true,
        username: session.username,
        role: session.discord_id === OWNER_DISCORD_ID
          ? "owner"
          : "user"
      });
    }

    // تسجيل الخروج
    if (
      url.pathname === "/auth/logout" &&
      request.method === "POST"
    ) {
      const sessionId = getCookie(request, "silver_hat_session");

      if (sessionId && env.DB) {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE session_id = ?"
        ).bind(sessionId).run();
      }

      return new Response(null, {
        status: 204,
        headers: {
          "Set-Cookie": clearCookie("silver_hat_session"),
          "Cache-Control": "no-store"
        }
      });
    }

    // عرض البوتات للمالك فقط
    if (
      url.pathname === "/api/bots" &&
      request.method === "GET"
    ) {
      const owner = await requireOwner(request, env);

      if (!owner) {
        return json({
          success: false,
          error: "Unauthorized"
        }, 403);
      }

      try {
        const bots = await fetchHostingBots(env);

        const savedNames = await env.DB.prepare(
          "SELECT bot_id, custom_name FROM bot_names"
        ).all();

        const nameMap = new Map(
          (savedNames.results || []).map(row => [
            row.bot_id,
            row.custom_name
          ])
        );

        return json({
          success: true,
          bots: bots.map((bot, index) => ({
            id: bot.id,
            name: nameMap.get(bot.id) || `Bot ${index + 1}`,
            state: bot.state,
            runtime: bot.runtime,
            account: bot.account
          }))
        });
      } catch {
        return json({
          success: false,
          error: "Could not load bots"
        }, 502);
      }
    }

    // تغيير الاسم الظاهر للبوت
    if (
      url.pathname === "/api/bots/name" &&
      request.method === "POST"
    ) {
      const owner = await requireOwner(request, env);

      if (!owner) {
        return json({
          success: false,
          error: "Unauthorized"
        }, 403);
      }

      try {
        const body = await request.json();
        const botId = String(body.bot_id || "").trim();
        const customName = String(body.name || "").trim();

        if (
          !botId ||
          botId.length > 100 ||
          !customName ||
          customName.length > 40
        ) {
          return json({
            success: false,
            error: "Invalid bot ID or name"
          }, 400);
        }

        const bots = await fetchHostingBots(env);
        const exists = bots.some(bot => bot.id === botId);

        if (!exists) {
          return json({
            success: false,
            error: "Bot not found"
          }, 404);
        }

        await env.DB.prepare(
          `INSERT INTO bot_names (bot_id, custom_name, updated_at)
           VALUES (?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(bot_id) DO UPDATE SET
           custom_name = excluded.custom_name,
           updated_at = CURRENT_TIMESTAMP`
        ).bind(botId, customName).run();

        return json({
          success: true,
          message: "Bot name updated"
        });
      } catch {
        return json({
          success: false,
          error: "Could not update bot name"
        }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  }
};
