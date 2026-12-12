
const OWNER_ID = "918524871141638206";
const CO_OWNER_ID = "997699894179536937";

const SESSION_DURATION = 7 * 24 * 60 * 60 * 1000;
const OAUTH_DURATION = 10 * 60 * 1000;

const ALLOWED_PERMISSIONS = [
  "view_bots",
  "rename_bots",
  "manage_admins",
  "manage_links"
];

async function ensureSchema(env) {
  const queries = [
    `CREATE TABLE IF NOT EXISTS oauth_states (
      state TEXT PRIMARY KEY,
      created_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS sessions (
      session_id TEXT PRIMARY KEY,
      discord_id TEXT NOT NULL,
      username TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS bot_names (
      bot_id TEXT PRIMARY KEY,
      custom_name TEXT NOT NULL,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS admins (
      discord_id TEXT PRIMARY KEY,
      username TEXT NOT NULL DEFAULT '',
      permissions TEXT NOT NULL DEFAULT '[]',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS site_links (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      url TEXT NOT NULL,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS activity_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_id TEXT NOT NULL,
      action TEXT NOT NULL,
      details TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`
  ];

  for (const query of queries) {
    await env.DB.prepare(query).run();
  }
}

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  const item = cookies.split(";")
    .map(v => v.trim())
    .find(v => v.startsWith(name + "="));

  return item ? item.slice(name.length + 1) : null;
}

function redirect(url, cookies = []) {
  const headers = new Headers({
    Location: url,
    "Cache-Control": "no-store"
  });

  for (const cookie of cookies) {
    headers.append("Set-Cookie", cookie);
  }

  return new Response(null, {
    status: 302,
    headers
  });
}

function clearCookie(name) {
  return `${name}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}

function validOrigin(request) {
  const origin = request.headers.get("Origin");

  if (!origin) return true;

  try {
    return new URL(origin).host === new URL(request.url).host;
  } catch {
    return false;
  }
}

async function getSession(request, env) {
  const sessionId = getCookie(request, "silver_hat_session");

  if (!sessionId) return null;

  return env.DB.prepare(
    `SELECT session_id, discord_id, username
     FROM sessions
     WHERE session_id = ? AND expires_at > ?`
  ).bind(sessionId, Date.now()).first();
}

async function getUserRole(discordId, env) {
  if (discordId === OWNER_ID) {
    return {
      role: "owner",
      permissions: ["*"]
    };
  }

  if (discordId === CO_OWNER_ID) {
    return {
      role: "co_owner",
      permissions: ["*"]
    };
  }

  const admin = await env.DB.prepare(
    `SELECT discord_id, username, permissions
     FROM admins WHERE discord_id = ?`
  ).bind(discordId).first();

  if (!admin) {
    return {
      role: "user",
      permissions: []
    };
  }

  let permissions = [];

  try {
    permissions = JSON.parse(admin.permissions || "[]");
  } catch {
    permissions = [];
  }

  return {
    role: "admin",
    permissions
  };
}

async function authorize(request, env, permission = null) {
  const session = await getSession(request, env);

  if (!session) return null;

  const access = await getUserRole(session.discord_id, env);

  if (access.role === "user") return null;

  if (
    permission &&
    !access.permissions.includes("*") &&
    !access.permissions.includes(permission)
  ) {
    return null;
  }

  return {
    ...session,
    ...access
  };
}

async function logActivity(env, actorId, action, details = "") {
  await env.DB.prepare(
    `INSERT INTO activity_logs (actor_id, action, details)
     VALUES (?, ?, ?)`
  ).bind(actorId, action, details).run();
}

async function controlHostingBot(env, botId, account, action) {
  const key = Number(account) === 1
    ? env.BOT_HOSTING_API_KEY
    : Number(account) === 2
      ? env.BOT_HOSTING_API_KEY_2
      : null;

  if (!key) throw new Error("Hosting account key unavailable");

  const response = await fetch(
    `https://bot-hosting.net/api/v1/deployments/${encodeURIComponent(botId)}/power`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${key}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        action,
        waitSeconds: action === "stop" ? 0 : 20
      })
    }
  );

  let data = {};
  try { data = await response.json(); } catch {}

  if (!response.ok || data.ok !== true) {
    throw new Error(data.error || data.reason || "Hosting control request failed");
  }

  return data;
}

async function fetchHostingBots(env) {
  const keys = [
    { key: env.BOT_HOSTING_API_KEY, account: 1 },
    { key: env.BOT_HOSTING_API_KEY_2, account: 2 }
  ].filter(item => item.key);

  if (!keys.length) {
    throw new Error("Hosting keys missing");
  }

  const results = await Promise.all(
    keys.map(async ({ key, account }) => {
      const response = await fetch(
        "https://bot-hosting.net/api/v1/deployments",
        {
          headers: {
            Authorization: `Bearer ${key}`
          }
        }
      );

      if (!response.ok) {
        throw new Error("Hosting API error");
      }

      const data = await response.json();

      const deployments = Array.isArray(data)
        ? data
        : data.deployments || [];

      return deployments.map(bot => ({
        id: String(bot.id),
        state: bot.state || "unknown",
        runtime: bot.runtime || null,
        account
      }));
    })
  );

  return results.flat();
}

async function handleDiscordLogin(request, env) {
  if (
    !env.DISCORD_CLIENT_ID ||
    !env.DISCORD_CLIENT_SECRET ||
    !env.DISCORD_REDIRECT_URI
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

async function handleDiscordCallback(request, env, url) {
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  const savedState = getCookie(request, "oauth_state");

  if (
    !code ||
    !state ||
    !savedState ||
    state !== savedState
  ) {
    return new Response("Invalid login request", {
      status: 400
    });
  }

  const stateRow = await env.DB.prepare(
    "SELECT state, created_at FROM oauth_states WHERE state = ?"
  ).bind(state).first();

  await env.DB.prepare(
    "DELETE FROM oauth_states WHERE state = ?"
  ).bind(state).run();

  if (
    !stateRow ||
    Date.now() - stateRow.created_at > OAUTH_DURATION ||
    Date.now() < stateRow.created_at
  ) {
    return new Response("Login session expired", {
      status: 400
    });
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
      return new Response("Discord login failed", {
        status: 502
      });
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      await ensureSchema(env);

      if (url.pathname === "/api/health") {
        return json({
          success: true,
          message: "Silver Hat API is working"
        });
      }

      if (
        url.pathname === "/auth/discord" &&
        request.method === "GET"
      ) {
        return handleDiscordLogin(request, env);
      }

      if (
        url.pathname === "/auth/discord/callback" &&
        request.method === "GET"
      ) {
        return handleDiscordCallback(request, env, url);
      }

      if (
        url.pathname === "/api/me" &&
        request.method === "GET"
      ) {
        const session = await getSession(request, env);

        if (!session) {
          return json({
            success: false,
            logged_in: false
          }, 401);
        }

        const access = await getUserRole(
          session.discord_id,
          env
        );

        return json({
          success: true,
          logged_in: true,
          username: session.username,
          discord_id: session.discord_id,
          role: access.role,
          permissions: access.permissions
        });
      }

      if (
        url.pathname === "/auth/logout" &&
        request.method === "POST"
      ) {
        if (!validOrigin(request)) {
          return json({ success: false }, 403);
        }

        const sessionId = getCookie(
          request,
          "silver_hat_session"
        );

        if (sessionId) {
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

      if (
        url.pathname === "/api/bots" &&
        request.method === "GET"
      ) {
        const actor = await authorize(
          request,
          env,
          "view_bots"
        );

        if (!actor) {
          return json({
            success: false,
            error: "Unauthorized"
          }, 403);
        }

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
      }

      if (
        url.pathname === "/api/bots/power" &&
        request.method === "POST"
      ) {
        if (!validOrigin(request)) {
          return json({ success: false, error: "Invalid origin" }, 403);
        }

        const actor = await authorize(request, env);
        if (!actor || !["owner", "co_owner"].includes(actor.role)) {
          return json({ success: false, error: "Unauthorized" }, 403);
        }

        let body;
        try {
          body = await request.json();
        } catch {
          return json({ success: false, error: "Invalid request body" }, 400);
        }

        const botId = String(body.bot_id || "").trim();
        const action = String(body.action || "").trim().toLowerCase();

        if (!botId || botId.length > 100 ||
            !["start", "stop", "restart"].includes(action)) {
          return json({ success: false, error: "Invalid bot or action" }, 400);
        }

        const bots = await fetchHostingBots(env);
        const bot = bots.find(item => item.id === botId);
        if (!bot) {
          return json({ success: false, error: "Bot not found" }, 404);
        }

        const result = await controlHostingBot(env, botId, bot.account, action);
        await logActivity(
          env,
          actor.discord_id,
          "bot_power",
          `${action}:${botId}`
        );

        return json({
          success: true,
          action,
          state: result.state || "unknown",
          hint: result.hint || null,
          logs: Array.isArray(result.logs) ? result.logs.slice(-8) : []
        });
      }

      if (
        url.pathname === "/api/bots/name" &&
        request.method === "POST"
      ) {
        if (!validOrigin(request)) {
          return json({ success: false }, 403);
        }

        const actor = await authorize(
          request,
          env,
          "rename_bots"
        );

        if (!actor) {
          return json({
            success: false,
            error: "Unauthorized"
          }, 403);
        }

        const body = await request.json();

        const botId = String(body.bot_id || "").trim();
        const name = String(body.name || "").trim();

        if (
          !botId ||
          botId.length > 100 ||
          !name ||
          name.length > 40
        ) {
          return json({
            success: false,
            error: "Invalid bot ID or name"
          }, 400);
        }

        const bots = await fetchHostingBots(env);

        if (!bots.some(bot => bot.id === botId)) {
          return json({
            success: false,
            error: "Bot not found"
          }, 404);
        }

        await env.DB.prepare(
          `INSERT INTO bot_names
           (bot_id, custom_name, updated_at)
           VALUES (?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(bot_id) DO UPDATE SET
           custom_name = excluded.custom_name,
           updated_at = CURRENT_TIMESTAMP`
        ).bind(botId, name).run();

        await logActivity(
          env,
          actor.discord_id,
          "rename_bot",
          botId
        );

        return json({
          success: true,
          message: "Bot name updated"
        });
      }

      if (
        url.pathname === "/api/admins" &&
        request.method === "GET"
      ) {
        const actor = await authorize(
          request,
          env,
          "manage_admins"
        );

        if (!actor) {
          return json({ success: false }, 403);
        }

        const result = await env.DB.prepare(
          `SELECT discord_id, username, permissions, created_at
           FROM admins ORDER BY created_at DESC`
        ).all();

        return json({
          success: true,
          admins: result.results || []
        });
      }

      if (
        url.pathname === "/api/admins" &&
        request.method === "POST"
      ) {
        if (!validOrigin(request)) {
          return json({ success: false }, 403);
        }

        const actor = await authorize(
          request,
          env,
          "manage_admins"
        );

        if (!actor) {
          return json({ success: false }, 403);
        }

        const body = await request.json();

        const discordId = String(
          body.discord_id || ""
        ).trim();

        const username = String(
          body.username || ""
        ).trim().slice(0, 80);

        const permissions = Array.isArray(body.permissions)
          ? [...new Set(body.permissions)]
          : [];

        if (
          !/^\d{17,20}$/.test(discordId) ||
          discordId === OWNER_ID ||
          discordId === CO_OWNER_ID ||
          permissions.length === 0 ||
          permissions.some(p => !ALLOWED_PERMISSIONS.includes(p))
        ) {
          return json({
            success: false,
            error: "Invalid administrator data"
          }, 400);
        }

        await env.DB.prepare(
          `INSERT INTO admins
           (discord_id, username, permissions)
           VALUES (?, ?, ?)
           ON CONFLICT(discord_id) DO UPDATE SET
           username = excluded.username,
           permissions = excluded.permissions`
        ).bind(
          discordId,
          username,
          JSON.stringify(permissions)
        ).run();

        await logActivity(
          env,
          actor.discord_id,
          "save_admin",
          discordId
        );

        return json({
          success: true,
          message: "Administrator saved"
        });
      }

      if (
        url.pathname.startsWith("/api/admins/") &&
        request.method === "DELETE"
      ) {
        if (!validOrigin(request)) {
          return json({ success: false }, 403);
        }

        const actor = await authorize(
          request,
          env,
          "manage_admins"
        );

        if (!actor) {
          return json({ success: false }, 403);
        }

        const discordId = decodeURIComponent(
          url.pathname.slice("/api/admins/".length)
        );

        if (
          !/^\d{17,20}$/.test(discordId) ||
          discordId === OWNER_ID ||
          discordId === CO_OWNER_ID
        ) {
          return json({
            success: false,
            error: "Invalid administrator"
          }, 400);
        }

        await env.DB.prepare(
          "DELETE FROM admins WHERE discord_id = ?"
        ).bind(discordId).run();

        await logActivity(
          env,
          actor.discord_id,
          "remove_admin",
          discordId
        );

        return json({
          success: true,
          message: "Administrator removed"
        });
      }

      if (
        url.pathname === "/api/public/links" &&
        request.method === "GET"
      ) {
        const result = await env.DB.prepare(
          "SELECT id, title, url FROM site_links ORDER BY id DESC"
        ).all();

        return json({
          success: true,
          links: result.results || []
        });
      }

      if (
        url.pathname === "/api/links" &&
        request.method === "GET"
      ) {
        const actor = await authorize(
          request,
          env,
          "manage_links"
        );

        if (!actor) {
          return json({ success: false }, 403);
        }

        const result = await env.DB.prepare(
          "SELECT id, title, url, created_at FROM site_links ORDER BY id DESC"
        ).all();

        return json({
          success: true,
          links: result.results || []
        });
      }

      if (
        url.pathname === "/api/links" &&
        request.method === "POST"
      ) {
        if (!validOrigin(request)) {
          return json({ success: false }, 403);
        }

        const actor = await authorize(
          request,
          env,
          "manage_links"
        );

        if (!actor) {
          return json({ success: false }, 403);
        }

        const body = await request.json();
        const title = String(body.title || "").trim();
        const link = String(body.url || "").trim();

        let parsed;

        try {
          parsed = new URL(link);
        } catch {
          return json({
            success: false,
            error: "Invalid URL"
          }, 400);
        }

        if (
          !title ||
          title.length > 80 ||
          !["https:", "http:"].includes(parsed.protocol)
        ) {
          return json({
            success: false,
            error: "Invalid link"
          }, 400);
        }

        await env.DB.prepare(
          "INSERT INTO site_links (title, url) VALUES (?, ?)"
        ).bind(title, parsed.toString()).run();

        await logActivity(
          env,
          actor.discord_id,
          "add_link",
          title
        );

        return json({ success: true });
      }

      if (
        url.pathname.startsWith("/api/links/") &&
        request.method === "PUT"
      ) {
        if (!validOrigin(request)) {
          return json({ success: false }, 403);
        }

        const actor = await authorize(request, env, "manage_links");
        if (!actor) {
          return json({ success: false }, 403);
        }

        const id = Number(url.pathname.slice("/api/links/".length));
        if (!Number.isSafeInteger(id) || id <= 0) {
          return json({ success: false, error: "Invalid link ID" }, 400);
        }

        let body;
        try {
          body = await request.json();
        } catch {
          return json({ success: false, error: "Invalid request body" }, 400);
        }

        const title = String(body.title || "").trim();
        const link = String(body.url || "").trim();
        let parsed;

        try {
          parsed = new URL(link);
        } catch {
          return json({ success: false, error: "Invalid URL" }, 400);
        }

        if (!title || title.length > 80 ||
            !["https:", "http:"].includes(parsed.protocol)) {
          return json({ success: false, error: "Invalid link" }, 400);
        }

        const updated = await env.DB.prepare(
          "UPDATE site_links SET title = ?, url = ? WHERE id = ?"
        ).bind(title, parsed.toString(), id).run();

        if (!updated.meta?.changes) {
          return json({ success: false, error: "Link not found" }, 404);
        }

        await logActivity(env, actor.discord_id, "edit_link", title);
        return json({ success: true });
      }

      if (
        url.pathname.startsWith("/api/links/") &&
        request.method === "DELETE"
      ) {
        if (!validOrigin(request)) {
          return json({ success: false }, 403);
        }

        const actor = await authorize(
          request,
          env,
          "manage_links"
        );

        if (!actor) {
          return json({ success: false }, 403);
        }

        const id = Number(
          url.pathname.slice("/api/links/".length)
        );

        if (!Number.isSafeInteger(id) || id <= 0) {
          return json({ success: false }, 400);
        }

        await env.DB.prepare(
          "DELETE FROM site_links WHERE id = ?"
        ).bind(id).run();

        await logActivity(
          env,
          actor.discord_id,
          "delete_link",
          String(id)
        );

        return json({ success: true });
      }

      if (
        url.pathname === "/api/activity" &&
        request.method === "GET"
      ) {
        const actor = await authorize(
          request,
          env,
          "manage_admins"
        );

        if (!actor) {
          return json({ success: false }, 403);
        }

        const result = await env.DB.prepare(
          `SELECT actor_id, action, details, created_at
           FROM activity_logs ORDER BY id DESC LIMIT 100`
        ).all();

        return json({
          success: true,
          logs: result.results || []
        });
      }

      return env.ASSETS.fetch(request);

    } catch (error) {
      console.error("Silver Hat error:", error);

      return json({
        success: false,
        error: "Internal server error"
      }, 500);
    }
  }
};
