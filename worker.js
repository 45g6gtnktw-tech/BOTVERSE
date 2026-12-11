
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      return Response.json({
        success: true,
        message: "Silver Hat API is working"
      });
    }

    if (url.pathname === "/api/bots") {
      const keys = [
        env.BOT_HOSTING_API_KEY,
        env.BOT_HOSTING_API_KEY_2
      ].filter(Boolean);

      if (keys.length === 0 || !env.DB) {
        return Response.json(
          { success: false, error: "Server configuration missing" },
          { status: 500 }
        );
      }

      try {
        const results = await Promise.all(
          keys.map(async (key, index) => {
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
              id: bot.id,
              state: bot.state,
              runtime: bot.runtime || null,
              account: index + 1
            }));
          })
        );

        const bots = results.flat();

        const savedNames = await env.DB
          .prepare("SELECT bot_id, custom_name FROM bot_names")
          .all();

        const nameMap = new Map(
          (savedNames.results || []).map(
            row => [row.bot_id, row.custom_name]
          )
        );

        return Response.json({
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
        return Response.json(
          { success: false, error: "Could not load bots" },
          { status: 502 }
        );
      }
    }

    return env.ASSETS.fetch(request);
  }
};
